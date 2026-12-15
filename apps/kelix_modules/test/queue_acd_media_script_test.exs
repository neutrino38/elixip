defmodule Kelix.Mod.Queue.AcdMediaScriptTest do
  @moduledoc """
  The waiting-media form of the reference ACD script, end to end (lot A8 of
  `docs/design/acd-plan.md`): `apps/kelixip/scripts/acd-media.exs` on a kelixip
  node under test, on the model of `queue_acd_script_test.exs` — a real INVITE
  from Alice routed by the kelixip router to `acd-media.exs` on the ACD domain,
  the hunt driven by the queue, Bob's handset a mockup peer, the media plane the
  mockup adapter.

  The proves of the lot:

    * the caller is answered 183 with OUR SDP (the media server's), not a
      bare provisional, and is bridged when the agent answers 200;
    * a caller who cancels while waiting in the queue gets a 487, and the
      queue's waiting list empties — the reservation is released.

  What the prompt itself does (starts on the inbound leg, stops before the
  bridge, everything freed on cancel) is pinned down at the framework level
  by `apps/elixip2/test/b2bua_waiting_media_test.exs`; here the mockup's media
  events go to the scenario instance, not to this process.
  """
  use ExUnit.Case, async: false
  import SIP.Test.Wait

  alias Kelix.Mod.{DialogState, Presence, Queue, Registrar}
  alias Kelix.Mod.Queue.Agents
  alias SIP.Test.Peers.Manual
  alias SIP.Test.Transport.Mockup

  @domain "acd8.example"
  @acd_domain "acd.acd8.example"
  @slug "support"

  @acd_script Path.expand("../../kelixip/scripts/acd-media.exs", __DIR__)

  @offer """
  v=0\r
  o=- 1 1 IN IP4 192.168.1.50\r
  s=-\r
  c=IN IP4 192.168.1.50\r
  t=0 0\r
  m=audio 40000 RTP/AVP 8 0 101\r
  a=rtpmap:8 PCMA/8000\r
  a=rtpmap:0 PCMU/8000\r
  a=rtpmap:101 telephone-event/8000\r
  a=sendrecv\r
  """

  setup do
    # The mockup media adapter for every media_connect() of this suite, and no
    # pool selector: run from the umbrella, :kelixip's config would have written
    # :mediaserver_selector into the :elixip2 env, and a resolved target would
    # then ask the (empty) pool instead of the mockup.
    prev_ms = Application.get_env(:elixip2, :mediaserver)
    prev_sel = Application.get_env(:elixip2, :mediaserver_selector)

    Application.put_env(:elixip2, :mediaserver, %{module: :mockup, url: "http://127.0.0.1:8080"})
    Application.delete_env(:elixip2, :mediaserver_selector)

    on_exit(fn ->
      if prev_ms,
        do: Application.put_env(:elixip2, :mediaserver, prev_ms),
        else: Application.delete_env(:elixip2, :mediaserver)

      if prev_sel, do: Application.put_env(:elixip2, :mediaserver_selector, prev_sel)
    end)

    # The node's media pool is up but empty: it would inject `module: :unavailable`
    # as every instance's :mediaserver_instance override, which media_connect/0
    # prefers over the global :mediaserver env. Stop it for the suite, as
    # control_api_test.exs does, so the mockup env wins.
    :ok = Supervisor.terminate_child(Kelix.Supervisor, Kelix.MediaPool)
    on_exit(fn -> Supervisor.restart_child(Kelix.Supervisor, Kelix.MediaPool) end)

    Kelix.Test.Fixtures.serve_domains("""
    [[domain]]
    name = "#{@domain}"

    [[domain]]
    name = "#{@acd_domain}"

      [[domain.call]]
      default = true
      script = "#{@acd_script}"
    """)

    start_supervised!(Registrar)
    start_supervised!(Presence)
    start_supervised!({DialogState, retry_ms: 20})

    path = Path.join(System.tmp_dir!(), "kelix-acd8-#{System.unique_integer([:positive])}.json")
    on_exit(fn -> File.rm_rf!(path) end)
    start_supervised!(Queue.child_spec(:queue, %{"queue_file" => path, "poll_ms" => 50}))

    # The script's load-time contract (`uses_modules: [:queue]`): the module a
    # node configured with it would have registered.
    Kelix.Test.Fixtures.with_module("queue", Queue)

    {:ok, _} =
      Queue.handle_control("create", %{"domain" => @acd_domain, "slug" => @slug})

    :ok
  end

  # ── the handsets ─────────────────────────────────────────────────────────────

  defp handset(user, instance) do
    %SIP.Uri{userpart: user, domain: "10.0.0.#{byte_size(instance)}", port: 5060}
    |> SIP.Uri.set_uri_param("unittest", instance)
  end

  defp peer!(uri) do
    tp = SIP.Transport.Selector.select_transport(uri).tp_pid
    :ok = Mockup.set_peer(tp, Manual)
    :ok = Mockup.attach_probe(tp)
    tp
  end

  defp register(user, instance) do
    req = %{
      method: :REGISTER,
      to: %SIP.Uri{userpart: user, domain: @domain},
      ruri: %SIP.Uri{userpart: user, domain: @domain},
      contact: handset(user, instance),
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

  # One member of the queue, on this test's own AOR: a stamped dialog left alive
  # by a previous test is read by `Kelix.Mod.DialogState` whatever the suite, so
  # each test gets its own agent. Registered and published, not yet logged in.
  defp member(user) do
    aor = "#{user}@#{@domain}"

    {:ok, _} =
      Queue.handle_control("member add", %{
        "domain" => @acd_domain,
        "slug" => @slug,
        "aor" => aor
      })

    assert until!(fn -> Agents.member(aor) != nil end)
    aor
  end

  # One agent, ready to take calls: registered, published, logged in.
  defp agent(user, instance) do
    aor = member(user)
    register(user, instance)
    publish(user)
    assert :ok = Agents.login(aor)
    assert until!(fn -> Agents.state(aor) == :available end), "#{user} available"
    {aor, handset(user, instance)}
  end

  # Alice's INVITE to the queue, with an SDP offer — the waiting-media form
  # answers it 183 with the media server's answer.
  defp invite(instance, callid) do
    branch = SIP.Msg.Ops.generate_branch_value()

    ruri =
      %SIP.Uri{scheme: "sip:", userpart: @slug, domain: @acd_domain}
      |> SIP.Uri.set_uri_param("unittest", instance)
      |> SIP.Transport.Selector.select_transport()

    %{
      "Max-Forwards" => "70",
      method: :INVITE,
      ruri: ruri,
      from: %SIP.Uri{
        scheme: "sip:",
        userpart: "alice",
        domain: @domain,
        hparams: %{"tag" => "alice-" <> callid}
      },
      to: %SIP.Uri{scheme: "sip:", userpart: @slug, domain: @acd_domain},
      contact: handset("alice", instance),
      callid: callid,
      cseq: [1, :INVITE],
      transid: branch,
      via: ["SIP/2.0/UDP 10.0.0.1:5060;branch=#{branch}"],
      useragent: "alice-test",
      contenttype: "application/sdp",
      body: [%{contenttype: "application/sdp", data: @offer}],
      contentlength: byte_size(@offer)
    }
  end

  defp ack(ok) do
    branch = SIP.Msg.Ops.generate_branch_value()
    [cseq, _] = ok.cseq

    %{
      "Max-Forwards" => "70",
      method: :ACK,
      ruri: ok.contact || ok.to,
      from: ok.from,
      to: ok.to,
      callid: ok.callid,
      cseq: [cseq, :ACK],
      transid: branch,
      via: ["SIP/2.0/UDP 10.0.0.1:5060;branch=#{branch}"],
      contentlength: 0
    }
  end

  # A CANCEL matches the INVITE's transaction: same branch, same CSeq number
  # (RFC 3261 §9.1) — the pattern of dialog_state_e2e_test.exs.
  defp cancel(invite) do
    [cseq, _] = invite.cseq
    %{invite | method: :CANCEL, cseq: [cseq, :CANCEL], body: [], contentlength: 0}
  end

  defp sdp_of(resp) do
    case Map.get(resp, :body) do
      [%{data: data} | _] -> data
      body when is_binary(body) -> body
      _ -> nil
    end
  end

  # The queue's waiting list, as the push sees it.
  defp waiting_count do
    receive do
      {:kelix_queues, @acd_domain, {:upsert, row}} ->
        if row.slug == @slug, do: length(row.waiting), else: waiting_count()
    after
      0 -> nil
    end
  end

  defp wait_waiting(n) do
    wait_until(5_000, fn ->
      case waiting_count() do
        ^n -> true
        _ -> false
      end
    end)
  end

  defp wait_until(0, _fun), do: flunk("timed out")

  defp wait_until(ms, fun) do
    if fun.() do
      :ok
    else
      Process.sleep(50)
      wait_until(ms - 50, fun)
    end
  end

  # ── the proves of the lot ────────────────────────────────────────────────────

  test "the caller gets a 183 with OUR SDP, the agent is rung, and the 200 bridges" do
    {_aor, bob_handset} = agent("bob-a8a", "a8-bob-a")
    alice_tp = peer!(handset("alice", "a8-a"))
    bob_tp = peer!(bob_handset)

    Mockup.inject(alice_tp, invite("a8-a", "a8-call-1"))

    # 100, then a 183 carrying an SDP answer — ours, from the media server: the
    # waiting prompt plays on the inbound leg from here on.
    assert_receive {:sip_mockup, {:response_sent, 100, _}}, 5_000
    assert_receive {:sip_mockup, {:response_sent, 183, resp183}}, 5_000
    assert is_binary(sdp_of(resp183))
    assert sdp_of(resp183) =~ "v=0"
    refute sdp_of(resp183) =~ "192.168.1.50"

    # the hunt hands the call to the agent's registered contact
    assert_receive {:sip_mockup, {:request_sent, :INVITE, fwd}}, 5_000
    assert fwd.ruri.userpart == "bob-a8a"
    # the outbound offer is ours too, not the caller's
    assert is_binary(SIP.Session.extract_sdp(fwd))
    refute SIP.Session.extract_sdp(fwd) =~ "192.168.1.50"

    # bob answers: the 200 crosses to the caller with an SDP answer, his ACK is
    # relayed back, and the call is bridged
    Manual.simulate(bob_tp, 200, 0)
    assert_receive {:sip_mockup, {:response_sent, 200, ok}}, 5_000
    assert is_binary(sdp_of(ok))
    assert sdp_of(ok) =~ "v=0"
    Mockup.inject(alice_tp, ack(ok))
    assert_receive {:sip_mockup, {:request_sent, :ACK, _}}, 5_000

    Manual.hangup(bob_tp)
    assert_receive {:sip_mockup, {:request_sent, :BYE, bye}}, 5_000
    assert bye.callid == "a8-call-1"
  end

  test "a caller who cancels while waiting gets a 487, and the waiting list empties" do
    {:ok, _} =
      Queue.handle_control("update", %{
        "domain" => @acd_domain,
        "slug" => @slug,
        "join_empty" => "true"
      })

    {:ok, %{queues: [_]}} = Kelix.Control.subscribe_queues(self(), @acd_domain)

    # registered and present, but never logged in: nobody to ring
    aor = member("bob-a8b")
    register("bob-a8b", "a8-bob-b")
    publish("bob-a8b")
    assert until!(fn -> Agents.state(aor) == :logged_out end)

    alice_tp = peer!(handset("alice", "a8-b"))
    inv = invite("a8-b", "a8-call-2")
    Mockup.inject(alice_tp, inv)

    assert_receive {:sip_mockup, {:response_sent, 183, _}}, 5_000
    refute_receive {:sip_mockup, {:request_sent, :INVITE, _}}, 500

    # the call is parked: it entered the queue's waiting list
    assert :ok = wait_waiting(1)

    # the caller gives up while waiting
    Mockup.inject(alice_tp, cancel(inv))
    assert_receive {:sip_mockup, {:response_sent, 487, _}}, 5_000

    # the reservation is released: the waiting list is empty again
    assert :ok = wait_waiting(0)
  end
end
