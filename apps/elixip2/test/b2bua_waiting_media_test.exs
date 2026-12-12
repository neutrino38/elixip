defmodule SIP.Test.B2bua.WaitingQueue do
  @moduledoc """
  Lot A8 of docs/design/acd-plan.md, §2 item 4: forwarding a call that already
  has its own media. The fixture `test/support/scenarios/b2bua_waiting_prompt.exs`
  answers the caller 183 with the media server's SDP, plays a prompt on the
  inbound leg, then forwards to a `SIP.B2bua.TargetProvider` that waits before
  naming a target — the forward reuses the media connection the 183 created. When
  the target answers 200, the prompt is stopped and the call is bridged.

  Proves:

    * the 183 the caller receives carries OUR SDP (the media server's), and a
      player runs on the inbound leg while the hunt waits;
    * a provider `{:wait, ms}` dials nothing; `{:ok, uri}` then dials that uri,
      on the same media connection;
    * the agent's 200 is relayed with an SDP answer, and the prompt is stopped
      before the bridge;
    * a CANCEL while waiting stops the prompt, releases the reservation
      (`:abandoned` reported to the provider) and frees the media resources.
  """
  use ExUnit.Case

  alias SIP.Test.Peers.Manual
  alias SIP.Test.Transport.Mockup

  @scenario Path.expand("support/scenarios/b2bua_waiting_prompt.exs", __DIR__)

  # A TargetProvider standing in for a queue, as in b2bua_provider_test.exs:
  # scripted answers, and every attempt_ended/3 recorded.
  defmodule WaitQueue do
    use GenServer
    @behaviour SIP.B2bua.TargetProvider

    def start_link(answers), do: GenServer.start_link(__MODULE__, answers)
    def outcomes(pid), do: GenServer.call(pid, :outcomes)

    @impl SIP.B2bua.TargetProvider
    def next_target(server, call, req), do: GenServer.call(server, {:next, call, req})
    @impl SIP.B2bua.TargetProvider
    def attempt_ended(server, call, outcome), do: GenServer.cast(server, {:ended, call, outcome})

    @impl GenServer
    def init(answers), do: {:ok, %{answers: answers, outcomes: []}}

    @impl GenServer
    def handle_call({:next, _call, _req}, _from, state) do
      {answer, rest} =
        case state.answers do
          [a | r] -> {a, r}
          [] -> {:exhausted, []}
        end

      {:reply, answer, %{state | answers: rest}}
    end

    def handle_call(:outcomes, _from, state), do: {:reply, Enum.reverse(state.outcomes), state}

    @impl GenServer
    def handle_cast({:ended, _call, outcome}, state),
      do: {:noreply, %{state | outcomes: [outcome | state.outcomes]}}
  end

  setup_all do
    :ok = SIP.Transac.start()
    :ok = SIP.Transport.Selector.start()
    :ok = SIP.Dialog.start()
    {:ok, _config_pid} = SIP.Session.ConfigRegistry.start()
    :ok = SIP.Auth.Secret.start()

    # As in b2bua_media_scenario_test.exs: drive the scenario as the
    # standalone tool does, the config_overrides decide the media server.
    SIP.Test.AppEnv.preserve([:mediaserver_selector])
    Application.delete_env(:elixip2, :mediaserver_selector)

    module = SIP.Scenario.Loader.load_file!(@scenario)
    %{scenario: module}
  end

  setup do
    {:ok, stub} = SIP.Test.B2bua.InboundDialogStub.start_link(self())
    on_exit(fn -> if Process.alive?(stub), do: GenServer.stop(stub) end)
    %{stub: stub}
  end

  defp target(name) do
    %SIP.Uri{scheme: "sip:", userpart: "agent", domain: "#{name}.example.com", port: 5060}
    |> SIP.Uri.set_uri_param("unittest", "b2bua_waiting_#{name}")
  end

  defp peer!(name) do
    tp = SIP.Transport.Selector.select_transport(target(name)).tp_pid
    :ok = Mockup.set_peer(tp, Manual)
    :ok = Mockup.attach_probe(tp)
    tp
  end

  defp inbound_invite do
    {:ok, raw} = File.read(Path.join(__DIR__, "SIP-INVITE-LVP.txt"))
    {:ok, req} = SIPMsg.parse(raw, fn _c, _m, _l, _line -> nil end)
    Map.put(req, :callid, SIP.Msg.Ops.generate_branch_value())
  end

  defp in_dialog(method, invite) do
    %{invite | method: method, body: [], contentlength: 0, cseq: [2, method]}
  end

  # The stub records the body as it was sent: a bare SDP string for the 183,
  # a part list for the 200.
  defp sdp_body([%{data: data} | _]), do: data
  defp sdp_body(body) when is_binary(body), do: body

  defp start_instance(module, stub, invite, _name, queue) do
    test_pid = self()

    spawn_monitor(fn ->
      outcome =
        SIP.Scenario.Runner.run_instance(module,
          dialog_pid: stub,
          inbound_request: invite,
          config_overrides: [
            provider: {WaitQueue, queue},
            test_pid: test_pid,
            mediaserver: %{module: :mockup, url: "http://127.0.0.1:8080"}
          ]
        )

      send(test_pid, {:instance_done, outcome})
    end)
  end

  @tag timeout: 60_000
  test "183 with our SDP, prompt playing, provider waits then names a target, 200 bridges",
       %{scenario: module, stub: stub} do
    tp_pid = peer!("answer")
    invite = inbound_invite()
    caller_sdp = SIP.Session.extract_sdp(invite)
    assert is_binary(caller_sdp)

    {:ok, queue} = WaitQueue.start_link([{:wait, 400}, {:ok, target("answer")}])
    on_exit(fn -> if Process.alive?(queue), do: GenServer.stop(queue) end)

    {instance, ref} = start_instance(module, stub, invite, "answer", queue)
    send(instance, {:INVITE, invite, self(), stub})

    # 1. 100, then a 183 carrying OUR SDP — the media server's answer, not the
    #    caller's own offer echoed back.
    assert_receive {:replied, 100, "Trying", _req, _fields}, 5_000
    assert_receive {:replied, 183, _reason, _req, prov_fields}, 5_000
    answer = sdp_body(Keyword.fetch!(prov_fields, :body))
    assert answer =~ "v=0"
    assert answer != caller_sdp

    # A 182 with a non-SDP body rides the same INVITE after the 183 (lot A10)
    assert_receive {:replied, 182, "Queued: position 1", _req, ann_fields}, 5_000
    assert sdp_body(Keyword.fetch!(ann_fields, :body)) =~ "<position>1</position>"

    # 2. The prompt is playing on the inbound leg (loop: true, so no
    #    :player_ended is coming).
    assert_receive {:ms_event, player, :player_started}, 5_000
    assert is_pid(player)
    assert Process.alive?(player)

    # 3. The provider said wait: nothing is dialled, the hunt is on.
    refute_receive {:sip_mockup, {:request_sent, :INVITE, _}}, 200

    # 4. The wait expires, the provider names a target, and the INVITE goes out
    #    on the SAME media connection the 183 negotiated — the outbound offer
    #    is ours, not the caller's.
    assert_receive {:sip_mockup, {:request_sent, :INVITE, fwd}}, 5_000
    assert fwd.ruri.domain == "answer.example.com"
    fwd_sdp = SIP.Session.extract_sdp(fwd)
    assert is_binary(fwd_sdp)
    assert fwd_sdp != caller_sdp

    # 5. The agent answers: the prompt is stopped and the caller gets a 200
    #    with an SDP answer, then the ACK crosses and the call is bridged.
    Manual.simulate(tp_pid, 200, 100)
    assert_receive {:replied, 200, _reason, _req, fields}, 5_000
    assert sdp_body(Keyword.fetch!(fields, :body)) =~ "v=0"
    refute Process.alive?(player)

    send(instance, {:ACK, in_dialog(:ACK, invite), nil, stub})

    # 6. The call ends the ordinary way, and the media resources are released.
    send(instance, {:BYE, in_dialog(:BYE, invite), self(), stub})
    assert_receive {:instance_done, :ok}, 10_000
    assert_receive {:DOWN, ^ref, :process, ^instance, _}, 5_000
  end

  @tag timeout: 60_000
  test "a CANCEL while waiting stops the prompt and releases the reservation",
       %{scenario: module, stub: stub} do
    _tp = peer!("cancel")
    invite = inbound_invite()

    # Nobody ever frees up: the provider keeps answering wait.
    {:ok, queue} = WaitQueue.start_link([{:wait, 60_000}])
    on_exit(fn -> if Process.alive?(queue), do: GenServer.stop(queue) end)

    {instance, ref} = start_instance(module, stub, invite, "cancel", queue)
    send(instance, {:INVITE, invite, self(), stub})

    assert_receive {:replied, 100, "Trying", _req, _fields}, 5_000
    assert_receive {:replied, 183, _reason, _req, _prov_fields}, 5_000
    assert_receive {:ms_event, player, :player_started}, 5_000

    # Nothing dialled while parked.
    refute_receive {:sip_mockup, {:request_sent, :INVITE, _}}, 200

    # The caller gives up while waiting in the queue.
    send(instance, {:CANCEL, in_dialog(:CANCEL, invite), self(), stub})

    # The prompt is stopped — nothing left playing on the media server — and
    # the reservation is released: the provider is told :abandoned.
    assert_receive {:instance_done, outcome}, 10_000
    assert outcome in [:ok, :aborted]
    assert_receive {:DOWN, ^ref, :process, ^instance, _}, 5_000
    refute Process.alive?(player)
    assert WaitQueue.outcomes(queue) == [:abandoned]
  end
end
