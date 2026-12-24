defmodule Kelix.Mod.Queue.WithAuthScriptTest do
  @moduledoc """
  The authenticated ACD reference script, end to end (lot A11 of
  `docs/design/acd-plan.md`): `apps/kelixip/scripts/queue-with-auth.exs` on a
  kelixip node under test, on the model of `queue_acd_script_test.exs` — a real
  INVITE from Alice routed by the kelixip router to `queue-with-auth.exs` on the
  ACD domain, the caller challenged on the digest, the hunt driven by the
  queue, Bob's handset a mockup peer, and the media plane the mockup adapter.

  The proves of the lot:

    * an INVITE without credentials gets a 407 whose realm is the one the
      script's `@realm` chose (nil: the served domain), and no call is placed;
    * with credentials, the call is placed in the queue (the R-URI's user part),
      walks the WebRTC offer ladder and is bridged when the agent answers;
    * an unknown queue is a 404 — after the authentication.
  """
  use ExUnit.Case, async: false
  import SIP.Test.Wait

  alias Kelix.Mod.{DialogState, Presence, Queue, Registrar}
  alias Kelix.Mod.Queue.Agents
  alias SIP.Test.Peers.Manual
  alias SIP.Test.Transport.Mockup

  @domain "acd11.example"
  @acd_domain "acd.acd11.example"
  @slug "support"
  @caller "alice"
  @password "secret"

  @ha1 SIP.Auth.compute_ha1("MD5", @caller, @acd_domain, @password)

  @script Path.expand("../../kelixip/scripts/queue-with-auth.exs", __DIR__)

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
    # The script now relays media: use the mockup adapter and keep the pool
    # selector from replacing it with an empty pool, as in queue_webrtc_relay_test.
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

    :ok = Supervisor.terminate_child(Kelix.Supervisor, Kelix.MediaPool)
    on_exit(fn -> Supervisor.restart_child(Kelix.Supervisor, Kelix.MediaPool) end)

    Kelix.Test.Fixtures.serve_domains("""
    [[domain]]
    name = "#{@domain}"

    [[domain]]
    name = "#{@acd_domain}"

      [[domain.call]]
      default = true
      script = "#{@script}"
    """)

    start_supervised!(Registrar)
    start_supervised!(Presence)
    start_supervised!({DialogState, retry_ms: 20})

    path = Path.join(System.tmp_dir!(), "kelix-acd11-#{System.unique_integer([:positive])}.json")
    on_exit(fn -> File.rm_rf!(path) end)
    start_supervised!(Queue.child_spec(:queue, %{"queue_file" => path, "poll_ms" => 50}))

    # The script's load-time contract (`uses_modules: [:queue, :auth_db]`): the
    # modules a node configured with them would have registered.
    Kelix.Test.Fixtures.with_module("queue", Queue)
    Kelix.Test.Fixtures.with_module("auth_db", Kelix.Mod.AuthDb)

    # The subscriber base: alice is known on the served (ACD) domain — the
    # realm @realm nil challenges on — anyone else is not.
    Application.put_env(:kelixip, :authdb_ha1_lookup, fn
      @caller, @acd_domain -> {:ok, @ha1}
      _user, _realm -> :notfound
    end)

    on_exit(fn -> Application.delete_env(:kelixip, :authdb_ha1_lookup) end)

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

  defp agent(user, instance) do
    aor = member(user)
    register(user, instance)
    publish(user)
    assert :ok = Agents.login(aor)
    assert until!(fn -> Agents.state(aor) == :available end), "#{user} available"
    {aor, handset(user, instance)}
  end

  # Alice's INVITE to the queue `slug`, as it comes off the wire.
  defp invite(instance, callid, slug, cseq \\ 1, auth \\ nil) do
    branch = SIP.Msg.Ops.generate_branch_value()
    # the digest's uri is the Request-URI as the app sees it — the ;unittest
    # param is consumed by the transport selector before routing
    ruri_str = "sip:#{slug}@#{@acd_domain}"

    ruri =
      %SIP.Uri{scheme: "sip:", userpart: slug, domain: @acd_domain}
      |> SIP.Uri.set_uri_param("unittest", instance)
      |> SIP.Transport.Selector.select_transport()

    req = %{
      "Max-Forwards" => "70",
      method: :INVITE,
      ruri: ruri,
      from: %SIP.Uri{
        scheme: "sip:",
        userpart: @caller,
        domain: @domain,
        hparams: %{"tag" => "alice-" <> callid}
      },
      to: %SIP.Uri{scheme: "sip:", userpart: slug, domain: @acd_domain},
      contact: handset("alice", instance),
      callid: callid,
      cseq: [cseq, :INVITE],
      transid: branch,
      via: ["SIP/2.0/UDP 10.0.0.1:5060;branch=#{branch}"],
      useragent: "alice-test",
      contenttype: "application/sdp",
      body: [%{contenttype: "application/sdp", data: @offer}],
      contentlength: byte_size(@offer)
    }

    if auth, do: Map.put(req, :proxyauthorization, credentials(ruri_str, auth)), else: req
  end

  defp credentials(ruri, challenge) do
    response =
      SIP.Auth.compute_auth_response_from_ha1("MD5", challenge["nonce"], @ha1, "INVITE", ruri, %{
        "nc" => "00000001",
        "cnonce" => "0a4f113b",
        "qop" => "auth"
      })

    %{
      :authproc => "Digest",
      "username" => @caller,
      "realm" => challenge["realm"],
      "nonce" => challenge["nonce"],
      "uri" => ruri,
      "response" => response,
      "algorithm" => "MD5",
      "qop" => "auth",
      "nc" => "00000001",
      "cnonce" => "0a4f113b"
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

  # The media transport of the offer an INVITE carries: the m= line's proto.
  defp offered_protocol(invite) do
    invite
    |> SIP.Session.extract_sdp()
    |> String.split(["\r\n", "\n"])
    |> Enum.find(&String.starts_with?(&1, "m="))
    |> String.split(" ")
    |> Enum.at(2)
  end

  # ── the proves of the lot ────────────────────────────────────────────────────

  test "a caller is challenged on the served domain, then queued and bridged" do
    {_aor, bob_handset} = agent("bob-wa", "wa-bob")
    alice_tp = peer!(handset("alice", "wa-a"))
    bob_tp = peer!(bob_handset)

    # no credentials: 100 then a 407 on the realm @realm nil chose — the served
    # (ACD) domain — and nothing is placed in the queue
    Mockup.inject(alice_tp, invite("wa-a", "wa-call-1", @slug))
    assert_receive {:sip_mockup, {:response_sent, 100, _}}, 5_000
    assert_receive {:sip_mockup, {:response_sent, 407, challenge}}, 5_000
    assert challenge.proxyauthenticate["realm"] == @acd_domain
    refute_receive {:sip_mockup, {:request_sent, :INVITE, _}}, 300

    # credentials: the same call is placed in the queue and the hunt runs
    auth = invite("wa-a", "wa-call-1", @slug, 2, challenge.proxyauthenticate)
    Mockup.inject(alice_tp, auth)

    assert_receive {:sip_mockup, {:response_sent, 180, _}}, 5_000
    assert_receive {:sip_mockup, {:request_sent, :INVITE, fwd}}, 5_000
    assert fwd.ruri.userpart == "bob-wa"
    assert offered_protocol(fwd) == "UDP/TLS/RTP/SAVPF"

    # Both legs terminate on the media server: neither SDP is Alice's offer
    # relayed unchanged with her address.
    fwd_sdp = SIP.Session.extract_sdp(fwd)
    assert is_binary(fwd_sdp)
    refute fwd_sdp =~ "192.168.1.50"

    # The profile presumes WebRTC on the agent, then walks down on 488 without
    # exposing those refusals to the caller.
    Manual.simulate(bob_tp, 488, 0)
    assert_receive {:sip_mockup, {:request_sent, :INVITE, avpf}}, 5_000
    assert offered_protocol(avpf) == "RTP/AVPF"

    Manual.simulate(bob_tp, 488, 0)
    assert_receive {:sip_mockup, {:request_sent, :INVITE, avp}}, 5_000
    assert offered_protocol(avp) == "RTP/AVP"
    refute_receive {:sip_mockup, {:response_sent, 488, _}}, 300

    Manual.simulate(bob_tp, 200, 0)
    assert_receive {:sip_mockup, {:response_sent, 200, ok}}, 5_000
    ok_sdp = SIP.Session.extract_sdp(ok)
    assert is_binary(ok_sdp)
    refute ok_sdp =~ "192.168.1.50"

    # Complete the ACK and hang up the agent: this exercises the media-aware
    # connected bridge and its resource cleanup, not only the queue hunt.
    Mockup.inject(alice_tp, ack(ok))
    assert_receive {:sip_mockup, {:request_sent, :ACK, _}}, 5_000

    Manual.hangup(bob_tp)
    assert_receive {:sip_mockup, {:request_sent, :BYE, bye}}, 5_000
    assert bye.callid == "wa-call-1"
  end

  test "an unknown queue is a 404, after the authentication" do
    agent("bob-wa2", "wa-bob2")
    alice_tp = peer!(handset("alice", "wa-b"))

    Mockup.inject(alice_tp, invite("wa-b", "wa-call-2", "nope"))
    assert_receive {:sip_mockup, {:response_sent, 407, challenge}}, 5_000

    auth = invite("wa-b", "wa-call-2", "nope", 2, challenge.proxyauthenticate)
    Mockup.inject(alice_tp, auth)

    # the caller authenticated, the queue does not exist: 404
    assert_receive {:sip_mockup, {:response_sent, 404, _}}, 5_000
    refute_receive {:sip_mockup, {:request_sent, :INVITE, _}}, 300
  end

  # The traced field case: an agent's handset refuses with 603 Decline. The
  # framework's default retry range stops at 599 (6xx is a "global" refusal
  # that stops a search, RFC 3261 §16.7 — right for one user's phones, wrong
  # for a queue whose targets are different agents), so unless the queue's
  # peer says otherwise the 603 is relayed to the caller and the hunt ends:
  # the call is cut instead of being offered to the next agent.
  test "an agent refusing with 603 Decline does not cut the call: the next agent rings" do
    {_aor_bob, bob_handset} = agent("bob-wr", "wr-bob")
    {_aor_cleo, cleo_handset} = agent("cleo-wr", "wr-cleo")
    alice_tp = peer!(handset("alice", "wr-a"))
    bob_tp = peer!(bob_handset)
    cleo_tp = peer!(cleo_handset)

    Mockup.inject(alice_tp, invite("wr-a", "wr-call-1", @slug))
    assert_receive {:sip_mockup, {:response_sent, 407, challenge}}, 5_000

    auth = invite("wr-a", "wr-call-1", @slug, 2, challenge.proxyauthenticate)
    Mockup.inject(alice_tp, auth)

    assert_receive {:sip_mockup, {:response_sent, 180, _}}, 5_000
    assert_receive {:sip_mockup, {:request_sent, :INVITE, first}}, 5_000

    by_user = %{"bob-wr" => bob_tp, "cleo-wr" => cleo_tp}

    # the first agent pressed Decline: 603
    Manual.simulate(Map.fetch!(by_user, first.ruri.userpart), 603, 0)

    # the call is not cut: no final answer goes to the caller…
    refute_receive {:sip_mockup, {:response_sent, 603, _}}, 500
    refute_receive {:sip_mockup, {:response_sent, 480, _}}, 500

    # …and the other agent is rung for the same call
    assert_receive {:sip_mockup, {:request_sent, :INVITE, second}}, 5_000
    assert second.ruri.userpart != first.ruri.userpart

    Manual.simulate(Map.fetch!(by_user, second.ruri.userpart), 200, 0)
    assert_receive {:sip_mockup, {:response_sent, 200, _}}, 5_000
  end

  # Regression: a ring-out must not leave the agent occupied. The hunt keeps
  # the leg dialog for the next target, and the dialog kept the attempt's AOR
  # stamp — so the agents table kept a live dialog row for the agent, he stayed
  # "ringing", `available_agents` excluded him, and with him the only available
  # member the round never completed: the call was never offered again until
  # max_wait. The framework now clears the leg's stamp when an attempt ends
  # unanswered (SIP.Session.B2bua.clear_attempt_aor/1, pushed by
  # SIP.Dialog.Events.stamp/2 and dropped by Kelix.Mod.DialogState), so the
  # agent is available again and the call comes back to him after `retry`.
  test "a ring-out frees the agent and the call returns to him after retry" do
    {:ok, _} =
      Queue.handle_control("update", %{
        "domain" => @acd_domain,
        "slug" => @slug,
        "ring_timeout" => "2",
        "retry" => "1",
        "max_wait" => "15"
      })

    # three members, one available — the traced field case
    {bob_aor, bob_handset} = agent("bob-r", "rr-bob")
    member("cleo-r")
    member("dan-r")
    alice_tp = peer!(handset("alice", "rr-a"))
    _bob_tp = peer!(bob_handset)

    Mockup.inject(alice_tp, invite("rr-a", "rr-call-1", @slug))
    assert_receive {:sip_mockup, {:response_sent, 407, challenge}}, 5_000
    auth = invite("rr-a", "rr-call-1", @slug, 2, challenge.proxyauthenticate)
    Mockup.inject(alice_tp, auth)

    assert_receive {:sip_mockup, {:response_sent, 180, _}}, 5_000
    assert_receive {:sip_mockup, {:request_sent, :INVITE, first}}, 5_000
    assert first.ruri.userpart == "bob-r"

    # bob never answers: ring timeout (2 s) → CANCEL → the attempt ends.
    # His occupancy row goes (he is not ringing any more)…
    assert until!(fn -> Agents.state(bob_aor) == :available end, 5_000)

    # …and the call comes back to him after retry (1 s) — a NEW transaction,
    # not a retransmission of the first INVITE (same transid): the receive
    # skips the retransmissions still queued in the mailbox.
    assert_receive {:sip_mockup, {:request_sent, :INVITE, second}}
                    when second.transid != first.transid,
                    8_000

    assert second.ruri.userpart == "bob-r"
  end
end
