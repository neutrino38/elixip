defmodule Kelix.Mod.Queue.AcdScriptTest do
  @moduledoc """
  The reference ACD script, end to end (lot A6 of `docs/design/acd-plan.md`):
  `apps/kelixip/scripts/acd.exs` on a kelixip node under test, on the model of
  `queue_agents_e2e_test.exs` — a real INVITE from Alice routed by the kelixip
  router to `acd.exs` on the ACD domain, the hunt driven by the queue, Bob's
  handset a mockup peer.

  The proves of the lot:

    * a call to the queue rings the logged-in agent and is bridged;
    * with no agent logged in (`join_empty`) the caller waits and is served when
      one logs in;
    * `max_wait` over ends the call with a final response.

  The suite runs on domains of its own: other suites leave stamped dialogs
  alive, and `Kelix.Mod.DialogState` reads every stamped dialog there is.
  """
  use ExUnit.Case, async: false
  import SIP.Test.Wait

  alias Kelix.Mod.{DialogState, Presence, Queue, Registrar}
  alias Kelix.Mod.Queue.Agents
  alias SIP.Test.Peers.Manual
  alias SIP.Test.Transport.Mockup

  @domain "acd6.example"
  @acd_domain "acd.acd6.example"
  @slug "support"

  @acd_script Path.expand("../../kelixip/scripts/acd.exs", __DIR__)

  setup do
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

    path = Path.join(System.tmp_dir!(), "kelix-acd6-#{System.unique_integer([:positive])}.json")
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

  # The instance names the mockup transport (`;unittest=…`), which is global:
  # one per test, so a scenario left over from a previous test cannot speak on
  # this one's wire.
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

    # the service handed the member to the agents table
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

  # Alice's INVITE to the queue, as it comes off the wire, on her own transport.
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
      contentlength: 0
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

  # ── the proves of the lot ────────────────────────────────────────────────────

  test "a call to the queue rings the logged-in agent and is bridged" do
    {_aor, bob_handset} = agent("bob-a", "a6-bob-a")
    alice_tp = peer!(handset("alice", "a6-a"))
    bob_tp = peer!(bob_handset)

    Mockup.inject(alice_tp, invite("a6-a", "a6-call-1"))

    # ringback first: 100, then 180 while the queue hunts
    assert_receive {:sip_mockup, {:response_sent, 100, _}}, 5_000
    assert_receive {:sip_mockup, {:response_sent, 180, _}}, 5_000

    # the hunt hands the call to the agent's registered contact
    assert_receive {:sip_mockup, {:request_sent, :INVITE, fwd}}, 5_000
    assert fwd.ruri.userpart == "bob-a"

    # bob answers: the 200 crosses to the caller, his ACK is relayed back
    Manual.simulate(bob_tp, 200, 0)
    assert_receive {:sip_mockup, {:response_sent, 200, ok}}, 5_000
    Mockup.inject(alice_tp, ack(ok))
    assert_receive {:sip_mockup, {:request_sent, :ACK, _}}, 5_000

    # bridged: bob hangs up and the BYE crosses to the caller
    Manual.hangup(bob_tp)
    assert_receive {:sip_mockup, {:request_sent, :BYE, bye}}, 5_000
    assert bye.callid == "a6-call-1"
  end

  test "with no agent logged in the caller waits, and is served when one logs in" do
    {:ok, _} =
      Queue.handle_control("update", %{
        "domain" => @acd_domain,
        "slug" => @slug,
        "join_empty" => "true"
      })

    # the agent's handset is registered and present, but he never logged in
    aor = member("bob-b")
    register("bob-b", "a6-bob-b")
    publish("bob-b")
    assert until!(fn -> Agents.state(aor) == :logged_out end)

    alice_tp = peer!(handset("alice", "a6-b"))
    bob_tp = peer!(handset("bob-b", "a6-bob-b"))

    Mockup.inject(alice_tp, invite("a6-b", "a6-call-2"))
    assert_receive {:sip_mockup, {:response_sent, 180, _}}, 5_000

    # nobody to ring: no INVITE goes out, the caller waits
    refute_receive {:sip_mockup, {:request_sent, :INVITE, _}}, 500

    # the agent logs in: within a poll the hunt offers him the waiting call
    assert :ok = Agents.login(aor)
    assert until!(fn -> Agents.state(aor) == :available end)

    assert_receive {:sip_mockup, {:request_sent, :INVITE, fwd}}, 5_000
    assert fwd.ruri.userpart == "bob-b"

    Manual.simulate(bob_tp, 200, 0)
    assert_receive {:sip_mockup, {:response_sent, 200, _}}, 5_000
  end

  test "max_wait over: the queue is exhausted and the caller gets a final response" do
    {:ok, _} =
      Queue.handle_control("update", %{
        "domain" => @acd_domain,
        "slug" => @slug,
        "join_empty" => "true",
        "max_wait" => "1"
      })

    # registered but never logs in: the call waits, and nobody comes
    member("bob-c")
    register("bob-c", "a6-bob-c")
    publish("bob-c")

    alice_tp = peer!(handset("alice", "a6-c"))
    Mockup.inject(alice_tp, invite("a6-c", "a6-call-3"))
    assert_receive {:sip_mockup, {:response_sent, 180, _}}, 5_000
    refute_receive {:sip_mockup, {:request_sent, :INVITE, _}}, 300

    # after max_wait (1 s) of waiting the hunt is exhausted: a final response
    assert_receive {:sip_mockup, {:response_sent, 480, _}}, 5_000
  end

  # Regression: a ring timeout makes b2bua_try_next/0 CANCEL the ringing branch;
  # the 487 answering that CANCEL used to be relayed to the caller (the framework
  # never hunts on a 487), ending the call at once instead of re-hunting until
  # max_wait.
  test "a ring timeout re-hunts until max_wait: the cancelled branch's 487 never reaches the caller" do
    {:ok, _} =
      Queue.handle_control("update", %{
        "domain" => @acd_domain,
        "slug" => @slug,
        "ring_timeout" => "1",
        "retry" => "1",
        "max_wait" => "4"
      })

    {_aor, bob_handset} = agent("bob-d", "a6-bob-d")
    alice_tp = peer!(handset("alice", "a6-d"))
    _bob_tp = peer!(bob_handset)

    Mockup.inject(alice_tp, invite("a6-d", "a6-call-4"))

    assert_receive {:sip_mockup, {:response_sent, 180, _}}, 5_000
    assert_receive {:sip_mockup, {:request_sent, :INVITE, first}}, 5_000
    assert first.ruri.userpart == "bob-d"

    # ring timeout (1 s): the hunt CANCELs the branch and parks the call for
    # retry (1 s). The mockup answers 200 to the CANCEL then 487 to the INVITE —
    # that 487 must NOT be relayed to the caller while the hunt is on.
    refute_receive {:sip_mockup, {:response_sent, 487, _}}, 2_000

    # after retry, the same agent is rung again — a NEW transaction, not a
    # retransmission of the first INVITE (the receive skips those still queued)
    assert_receive {:sip_mockup, {:request_sent, :INVITE, second}}
                    when second.transid != first.transid,
                    5_000

    assert second.ruri.userpart == "bob-d"
    refute_receive {:sip_mockup, {:response_sent, 487, _}}, 1_500

    # max_wait (4 s) over: the caller finally gets the final — 480, not a 487
    assert_receive {:sip_mockup, {:response_sent, 480, _}}, 10_000
  end
end
