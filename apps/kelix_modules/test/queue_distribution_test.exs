defmodule Kelix.Mod.Queue.DistributionTest do
  @moduledoc """
  The distribution (lot A4 of `docs/design/acd-plan.md`): `Kelix.Mod.Queue` as
  a `SIP.B2bua.TargetProvider` — `peer/2` hands the script the peer, the queue
  server keeps the waiting calls, the policy (`Kelix.Mod.Queue.Policy`) decides
  which call gets which agent, the reservation is taken in the agents table and
  released whatever happens, and the rung comes from the registrar
  (`Registrar.targets_aor/1`, one registered contact per agent).

  The proves of the lot, with one registered peer per agent:

    * two callers and one agent, the first caller is served first whatever the
      polling order;
    * three calls over three agents follow the member order under `round_robin`;
    * an agent who does not answer is skipped for that call and gets the next;
    * an agent in wrap-up is not offered a call;
    * a caller who cancels frees its place and its reservation;
    * an agent in two queues is offered one call.

  Plus `max_wait` / `join_empty` answering `:exhausted`, and `peer/2`'s errors.
  """
  use ExUnit.Case, async: false
  import SIP.Test.Wait

  alias Kelix.Mod.{DialogState, Presence, Queue, Registrar}
  alias Kelix.Mod.Queue.Agents

  @domain "dist.example"
  @acd_domain "acd.dist.example"
  @support {@acd_domain, "support"}
  @sales {@acd_domain, "sales"}

  defp aor(user), do: "#{user}@#{@domain}"

  setup do
    Kelix.Test.Fixtures.serve_domains("""
    [[domain]]
    name = "#{@domain}"

    [[domain]]
    name = "#{@acd_domain}"
    """)

    start_supervised!(Registrar)
    start_supervised!(Presence)
    start_supervised!({DialogState, retry_ms: 20})

    path = Path.join(System.tmp_dir!(), "kelix-dist-#{System.unique_integer([:positive])}.json")
    on_exit(fn -> File.rm_rf!(path) end)
    start_supervised!(Queue.child_spec(:queue, %{"queue_file" => path, "poll_ms" => 50}))

    :ok
  end

  # ── one agent, ready to take calls: registered, published, logged in ────────

  defp handset(user) do
    %SIP.Uri{userpart: user, domain: "10.0.0.1", port: 5060}
    |> SIP.Uri.set_uri_param("unittest", user)
  end

  defp register(user) do
    req = %{
      method: :REGISTER,
      to: %SIP.Uri{userpart: user, domain: @domain},
      ruri: %SIP.Uri{userpart: user, domain: @domain},
      contact: handset(user),
      expires: 3600,
      callid: "reg-#{user}-#{System.unique_integer([:positive])}"
    }

    {:registered, _} = Registrar.save(req, @domain)
    :ok = Presence.registration_changed(@domain, user)
  end

  @flow %{received: {:udp, {10, 0, 0, 9}, 5060}, tp_pid: self(), tp_module: SIP.Transport.Mockup}

  defp publish(user) do
    doc = SIP.Presence.Doc.new("sip:#{user}@#{@domain}", :open)

    pub =
      %SIP.Publication{
        username: user,
        domain: @domain,
        event: "presence",
        operation: :initial,
        content_type: "application/pidf+xml",
        body: "<presence/>",
        doc: doc,
        sender: "sip:#{user}@#{@domain}",
        flow: @flow
      }
      |> SIP.Publication.grant(3600)

    {:ok, _, _} = Presence.publish(@domain, pub)
  end

  defp agent(user) do
    register(user)
    publish(user)
    assert :ok = Agents.login(aor(user))
    assert until!(fn -> Agents.state(aor(user)) == :available end), "#{user} available"
    :ok
  end

  # ── declaring queues ────────────────────────────────────────────────────────

  defp create(slug, extra \\ %{}) do
    {:ok, _} =
      Queue.handle_control(
        "create",
        Map.merge(%{"domain" => @acd_domain, "slug" => slug}, extra)
      )
  end

  defp add_member(key, user, fields \\ %{}) do
    {_domain, slug} = key

    {:ok, _} =
      Queue.handle_control("member add", %{
        "domain" => @acd_domain,
        "slug" => slug,
        "aor" => aor(user)
      }
      |> Map.merge(fields))

    # the service handed the member to the agents table
    assert until!(fn -> Agents.member(aor(user)) != nil end)
    :ok
  end

  defp next(key, call),
    do: Queue.next_target(key, call, %{method: :INVITE, callid: "dist-#{inspect(call)}"})

  defp ended(key, call, outcome), do: Queue.attempt_ended(key, call, outcome)

  defp offered_aor(opts), do: opts[:aor] && opts[:aor].userpart

  # ── peer/2 ──────────────────────────────────────────────────────────────────

  describe "peer/2" do
    test "unknown queue, empty queue, then the peer with the provider wired" do
      assert {:error, :unknown_queue} = Queue.peer(%{domain: @acd_domain}, "nope")

      create("support")
      add_member(@support, "bob")

      # declared, but no member logged in and join_empty is false: empty
      assert {:error, :empty} = Queue.peer(%{domain: @acd_domain}, "support")

      agent("bob")

      assert {:ok, peer} = Queue.peer(%{domain: @acd_domain}, "support")
      assert %SIP.B2bua.Peer{} = peer
      assert peer.provider == {Queue, @support}
      assert peer.fork == :serial
      assert peer.notify_progress == true
    end

    test "join_empty=true hands the peer even with nobody logged in" do
      create("support", %{"join_empty" => "true"})
      assert {:ok, _peer} = Queue.peer(%{domain: @acd_domain}, "support")
    end
  end

  # ── the proves ──────────────────────────────────────────────────────────────

  test "two callers and one agent: the first caller is served first, whatever the polling order" do
    create("support", %{"join_empty" => "true"})
    add_member(@support, "bob")

    call1 = make_ref()
    call2 = make_ref()

    # both callers queue while nobody is logged in: their arrival order is set
    assert {:wait, _} = next(@support, call1)
    assert {:wait, _} = next(@support, call2)

    agent("bob")

    # the second caller polls first: it still waits, the first caller is served
    assert {:wait, _} = next(@support, call2)
    assert {:ok, _rung, opts} = next(@support, call1)
    assert opts[:aor].userpart == "bob"
    assert opts[:ring_timeout] == 15_000
    assert Agents.reserved?(aor("bob"))
  end

  test "three calls over three agents follow the member order under round_robin" do
    create("support", %{"strategy" => "round_robin"})
    add_member(@support, "bob")
    add_member(@support, "carol")
    add_member(@support, "dave")
    agent("bob")
    agent("carol")
    agent("dave")

    # the rung is the agent's registered contact, resolved by the registrar
    assert {:ok, rung1, o1} = next(@support, make_ref())
    assert [uri1] = rung1
    assert uri1.userpart == "bob"
    assert offered_aor(o1) == "bob"
    assert o1[:ring_timeout] == 15_000

    assert {:ok, _rung2, o2} = next(@support, make_ref())
    assert offered_aor(o2) == "carol"

    assert {:ok, _rung3, o3} = next(@support, make_ref())
    assert offered_aor(o3) == "dave"

    # every agent is reserved now: a fourth caller waits
    assert {:wait, _} = next(@support, make_ref())
  end

  test "the member's webrtc flag is stamped on the attempt's leg opts" do
    create("support", %{"strategy" => "round_robin"})
    add_member(@support, "bob")
    add_member(@support, "carol", %{"webrtc" => "false"})
    agent("bob")
    agent("carol")

    call = make_ref()

    # bob, declared without the flag, is presumed to do WebRTC
    assert {:ok, [_uri], o1} = next(@support, call)
    assert offered_aor(o1) == "bob"
    assert o1[:webrtc] == true

    assert :ok = ended(@support, call, {:no_answer, handset("bob")})

    # carol declared webrtc: false: the attempt carries it, so the framework
    # offers her plain SIP/RTP straight away when the call relays media
    assert {:ok, [_uri], o2} = next(@support, call)
    assert offered_aor(o2) == "carol"
    assert o2[:webrtc] == false
  end

  test "an agent who does not answer is skipped for that call and gets the next call" do
    create("support", %{"strategy" => "round_robin", "retry" => "1"})
    add_member(@support, "bob")
    add_member(@support, "carol")
    agent("bob")
    agent("carol")

    call1 = make_ref()
    assert {:ok, _, o1} = next(@support, call1)
    assert offered_aor(o1) == "bob"

    # bob rings out: skipped for THIS call, the reservation is released
    assert :ok = ended(@support, call1, {:no_answer, handset("bob")})
    assert Agents.reserved?(aor("bob")) == false

    assert {:ok, _, o2} = next(@support, call1)
    assert offered_aor(o2) == "carol"

    assert :ok = ended(@support, call1, {:no_answer, handset("carol")})

    # both agents tried for this call: the round is complete, the call waits retry
    assert {:wait, _} = next(@support, call1)

    # the next call gets bob (the rotation moved on)
    call2 = make_ref()
    assert {:ok, _, o3} = next(@support, call2)
    assert offered_aor(o3) == "bob"
  end

  test "an agent in wrap-up is not offered a call, and is offered again when it ends" do
    create("support", %{"wrapup" => "1"})
    add_member(@support, "bob")
    agent("bob")

    call1 = make_ref()
    assert {:ok, rung, _opts} = next(@support, call1)

    # bob answers: the call leaves the queue, the wrap-up will start when his
    # last dialog terminates
    assert :ok = ended(@support, call1, {:answered, hd(rung)})

    dlg = spawn(fn -> Process.sleep(:infinity) end)
    on_exit(fn -> Process.exit(dlg, :kill) end)

    push_dialog(dlg, "wrap-1", :confirmed)
    assert until!(fn -> Agents.state(aor("bob")) == :on_call end)

    call2 = make_ref()
    assert {:wait, _} = next(@support, call2)

    # the dialog ends: the wrap-up starts
    push_dialog(dlg, "wrap-1", :terminated, event: :remote_bye)
    assert until!(fn -> Agents.state(aor("bob")) == :wrapup end, 2_000)

    # in wrap-up: not offered
    assert {:wait, _} = next(@support, call2)

    # wrap-up over: offered again
    assert until!(fn -> Agents.state(aor("bob")) == :available end, 3_000)
    assert {:ok, _, opts} = next(@support, call2)
    assert opts[:aor].userpart == "bob"
  end

  # Since the framework reports {:answered, uri} live (1.10.2-2), the answer
  # is known at the answer — but the call's LENGTH is only known at its end,
  # when the caller process dies. The served-call estimate (lot A10) and the
  # longest_idle ranking are fed there, not at the answer, where only the
  # ring time would be known.
  test "the served-call estimate and the longest_idle ranking are fed at the END of the call" do
    create("support")
    add_member(@support, "bob")
    agent("bob")

    test_pid = self()
    call = make_ref()

    caller =
      spawn(fn ->
        result = Queue.next_target(@support, call, %{method: :INVITE, callid: "dur-1"})
        send(test_pid, {:next_result, result})
        Process.sleep(:infinity)
      end)

    assert_receive {:next_result, {:ok, rung, _opts}}, 2_000
    assert :ok = ended(@support, call, {:answered, hd(rung)})

    # at the answer, nothing is fed yet
    server = Kelix.Mod.Queue.Server.whereis(@support)
    assert :sys.get_state(server).call_durations == []
    assert :sys.get_state(server).last_call_ended == %{}

    # the caller process dies: the call ends, and its talk time is fed
    Process.exit(caller, :kill)

    assert until!(fn -> :sys.get_state(server).call_durations != [] end, 2_000)
    state = :sys.get_state(server)
    assert [talk_ms] = state.call_durations
    assert is_integer(talk_ms) and talk_ms >= 0
    assert Map.has_key?(state.last_call_ended, aor("bob"))
  end

  test "a caller who cancels frees its place and its reservation" do
    create("support")
    add_member(@support, "bob")
    agent("bob")

    call1 = make_ref()
    assert {:ok, _, _} = next(@support, call1)
    assert Agents.reserved?(aor("bob")) == true

    assert :ok = ended(@support, call1, :abandoned)
    assert Agents.reserved?(aor("bob")) == false

    call2 = make_ref()
    assert {:ok, _, opts} = next(@support, call2)
    assert opts[:aor].userpart == "bob"
  end

  test "a caller whose process dies frees its place and its reservation" do
    create("support")
    add_member(@support, "bob")
    agent("bob")

    test_pid = self()

    holder =
      spawn(fn ->
        call = make_ref()
        result = Queue.next_target(@support, call, %{})
        send(test_pid, {:served, call, result})
        receive do: (:die -> :ok)
      end)

    assert_receive {:served, _call, {:ok, _, opts}}, 5_000
    assert opts[:aor].userpart == "bob"
    assert Agents.reserved?(aor("bob")) == true

    # the scenario dies without reporting: the monitor of the calling process
    # releases the reservation
    Process.exit(holder, :kill)
    assert until!(fn -> Agents.reserved?(aor("bob")) == false end)

    # and its place is freed: another caller is served
    assert {:ok, _, opts2} = next(@support, make_ref())
    assert opts2[:aor].userpart == "bob"
  end

  test "an agent in two queues is offered one call" do
    create("support")
    create("sales")
    add_member(@support, "bob")
    add_member(@sales, "bob")
    agent("bob")

    call1 = make_ref()
    assert {:ok, _, opts1} = next(@support, call1)
    assert opts1[:aor].userpart == "bob"
    assert Agents.reserved?(aor("bob")) == true

    # the same agent asked by the other queue: not offered twice
    call2 = make_ref()
    assert {:wait, _} = next(@sales, call2)

    # the first call ends: the agent is free for the second queue
    assert :ok = ended(@support, call1, {:rejected, handset("bob"), 486})
    assert Agents.reserved?(aor("bob")) == false

    assert {:ok, _, opts2} = next(@sales, call2)
    assert opts2[:aor].userpart == "bob"
  end

  # ── max_wait and join_empty answer :exhausted ───────────────────────────────

  describe ":exhausted" do
    test "no member logged in and join_empty=false" do
      create("support")
      add_member(@support, "bob")
      register("bob")
      publish("bob")

      assert :exhausted = next(@support, make_ref())
    end

    test "join_empty=true waits instead; max_wait ends the call" do
      create("support", %{"join_empty" => "true", "max_wait" => "1"})
      add_member(@support, "bob")

      call = make_ref()
      assert {:wait, _} = next(@support, call)

      Process.sleep(1_200)
      assert :exhausted = next(@support, call)
    end
  end

  # ── stand-in dialogs, as in queue_agents_test.exs ───────────────────────────

  defp push_dialog(dlg, callid, state, opts \\ []) do
    info = %{
      callid: callid,
      fromtag: "ftag-" <> callid,
      totag: if(state == :trying, do: nil, else: "ttag-" <> callid),
      direction: :outbound,
      method: :INVITE,
      state: state,
      event: Keyword.get(opts, :event),
      remote_aor: %SIP.Uri{scheme: "sip:", userpart: "bob", domain: @domain},
      from: %SIP.Uri{userpart: "alice", domain: @domain},
      to: %SIP.Uri{userpart: "bob", domain: @domain},
      ruri: nil,
      created_at: DateTime.utc_now(),
      confirmed_at: if(state == :confirmed, do: DateTime.utc_now())
    }

    send(DialogState, {:sip_dialog, dlg, info})
  end
end
