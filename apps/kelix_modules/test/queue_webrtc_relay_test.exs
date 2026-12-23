defmodule Kelix.Mod.Queue.WebrtcRelayTest do
  @moduledoc """
  The queue SBB's media-relay option, end to end: `Queue.SBB.queue/1` with
  `media: {:mediaserver, …}` and `profile: :webrtc_if_supported`, on the test
  script `test/support/scripts/acd_webrtc_relay.exs` — a real INVITE from Alice
  routed by the kelixip router, the hunt driven by the queue, the agent's
  handset a mockup peer, the media plane the mockup adapter. On the model of
  `queue_acd_media_script_test.exs`.

  The proves:

    * a member declared `webrtc: false` is offered plain RTP/AVP straight away
      — no WebRTC offer, no 488 round trip to discover what the flag already
      says;
    * a member presumed WebRTC (the default) is offered WebRTC first, and a 488
      walks the ladder down — AVPF, then AVP — on new INVITEs to the same
      agent, none of which the caller sees;
    * `:profile` without `:media`, an unknown `:profile`, and no media server
      to connect are each refused with the response and the verdict they
      declare.
  """
  use ExUnit.Case, async: false
  import SIP.Test.Wait

  alias Kelix.Mod.{DialogState, Presence, Queue, Registrar}
  alias Kelix.Mod.Queue.Agents
  alias SIP.Test.Peers.Manual
  alias SIP.Test.Transport.Mockup

  @domain "acd9.example"
  @acd_domain "acd.acd9.example"
  @slug "support"

  @script Path.expand("support/scripts/acd_webrtc_relay.exs", __DIR__)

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
    # pool selector — see queue_acd_media_script_test.exs for why.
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

    path = Path.join(System.tmp_dir!(), "kelix-acd9-#{System.unique_integer([:positive])}.json")
    on_exit(fn -> File.rm_rf!(path) end)
    start_supervised!(Queue.child_spec(:queue, %{"queue_file" => path, "poll_ms" => 50}))

    Kelix.Test.Fixtures.with_module("queue", Queue)

    {:ok, _} =
      Queue.handle_control("create", %{"domain" => @acd_domain, "slug" => @slug})

    # The test script reports every block return here. The registration dies
    # with the test process — no cleanup to do.
    Process.register(self(), :acd_relay_probe)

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

  defp member(user, fields \\ %{}) do
    aor = "#{user}@#{@domain}"

    {:ok, _} =
      Queue.handle_control(
        "member add",
        %{"domain" => @acd_domain, "slug" => @slug, "aor" => aor} |> Map.merge(fields)
      )

    assert until!(fn -> Agents.member(aor) != nil end)
    aor
  end

  # One agent, ready to take calls: registered, published, logged in.
  defp agent(user, instance, fields \\ %{}) do
    aor = member(user, fields)
    register(user, instance)
    publish(user)
    assert :ok = Agents.login(aor)
    assert until!(fn -> Agents.state(aor) == :available end), "#{user} available"
    {aor, handset(user, instance)}
  end

  # Alice's INVITE to the queue `slug`, with an SDP offer.
  defp invite(slug, instance, callid) do
    branch = SIP.Msg.Ops.generate_branch_value()

    ruri =
      %SIP.Uri{scheme: "sip:", userpart: slug, domain: @acd_domain}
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
      to: %SIP.Uri{scheme: "sip:", userpart: slug, domain: @acd_domain},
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

  defp sdp_of(resp) do
    case Map.get(resp, :body) do
      [%{data: data} | _] -> data
      body when is_binary(body) -> body
      _ -> nil
    end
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

  defp cseq(invite), do: invite.cseq |> hd()

  # ── the proves ───────────────────────────────────────────────────────────────

  test "a member declared webrtc: false is offered plain RTP/AVP straight away" do
    {_aor, bob_handset} = agent("bob-r1", "r1-bob", %{"webrtc" => "false"})
    alice_tp = peer!(handset("alice", "r1-a"))
    bob_tp = peer!(bob_handset)

    Mockup.inject(alice_tp, invite(@slug, "r1-a", "r1-call-1"))

    assert_receive {:sip_mockup, {:response_sent, 100, _}}, 5_000

    # The agent is rung with a plain RTP/AVP offer — the flag clamped the
    # ladder to its bottom rung, no WebRTC offer was spent first.
    assert_receive {:sip_mockup, {:request_sent, :INVITE, fwd}}, 5_000
    assert fwd.ruri.userpart == "bob-r1"
    assert offered_protocol(fwd) == "RTP/AVP"

    Manual.simulate(bob_tp, 200, 0)
    assert_receive {:sip_mockup, {:response_sent, 200, ok}}, 5_000
    assert is_binary(sdp_of(ok))
    Mockup.inject(alice_tp, ack(ok))
    assert_receive {:sip_mockup, {:request_sent, :ACK, _}}, 5_000
    assert_receive {:queue_return, {:queue, :connected, %{}}}, 5_000

    Manual.hangup(bob_tp)
    assert_receive {:sip_mockup, {:request_sent, :BYE, bye}}, 5_000
    assert bye.callid == "r1-call-1"
  end

  test "a member presumed WebRTC walks the ladder down on 488, unseen by the caller" do
    {_aor, bob_handset} = agent("bob-r2", "r2-bob")
    alice_tp = peer!(handset("alice", "r2-a"))
    bob_tp = peer!(bob_handset)

    Mockup.inject(alice_tp, invite(@slug, "r2-a", "r2-call-1"))

    assert_receive {:sip_mockup, {:response_sent, 100, _}}, 5_000

    # WebRTC presumed: the first offer is DTLS-SRTP/SAVPF.
    assert_receive {:sip_mockup, {:request_sent, :INVITE, webrtc}}, 5_000
    assert webrtc.ruri.userpart == "bob-r2"
    assert offered_protocol(webrtc) == "UDP/TLS/RTP/SAVPF"

    # 488: the body, not the device — the same agent is re-offered AVPF on a
    # new INVITE (new CSeq, same Call-ID).
    Manual.simulate(bob_tp, 488, 0)
    assert_receive {:sip_mockup, {:request_sent, :INVITE, avpf}}, 5_000
    assert avpf.ruri.userpart == "bob-r2"
    assert offered_protocol(avpf) == "RTP/AVPF"
    assert cseq(avpf) == cseq(webrtc) + 1
    assert avpf.callid == webrtc.callid

    Manual.simulate(bob_tp, 488, 0)
    assert_receive {:sip_mockup, {:request_sent, :INVITE, avp}}, 5_000
    assert offered_protocol(avp) == "RTP/AVP"
    assert cseq(avp) == cseq(avpf) + 1

    # None of the refusals reached the caller: the ladder is the framework's
    # business, and the hunt is still on.
    refute_receive {:sip_mockup, {:response_sent, 488, _}}, 300

    Manual.simulate(bob_tp, 200, 0)
    assert_receive {:sip_mockup, {:response_sent, 200, ok}}, 5_000
    assert is_binary(sdp_of(ok))
    Mockup.inject(alice_tp, ack(ok))
    assert_receive {:sip_mockup, {:request_sent, :ACK, _}}, 5_000
    assert_receive {:queue_return, {:queue, :connected, %{}}}, 5_000

    Manual.hangup(bob_tp)
    assert_receive {:sip_mockup, {:request_sent, :BYE, _}}, 5_000
  end

  test ":profile without :media is refused where it was written" do
    alice_tp = peer!(handset("alice", "r3-a"))

    Mockup.inject(alice_tp, invite("nomedia", "r3-a", "r3-call-1"))

    assert_receive {:sip_mockup, {:response_sent, 100, _}}, 5_000
    assert_receive {:sip_mockup, {:response_sent, 500, _}}, 5_000

    assert_receive {:queue_return,
                    {:queue, :failed, %{reason: :profile_needs_media_server}}},
                   5_000

    # No agent was ever rung.
    refute_receive {:sip_mockup, {:request_sent, :INVITE, _}}, 300
  end

  test "an unknown :profile is refused where it was written" do
    alice_tp = peer!(handset("alice", "r4-a"))

    Mockup.inject(alice_tp, invite("badprofile", "r4-a", "r4-call-1"))

    assert_receive {:sip_mockup, {:response_sent, 100, _}}, 5_000
    assert_receive {:sip_mockup, {:response_sent, 500, _}}, 5_000

    assert_receive {:queue_return, {:queue, :failed, %{reason: :unknown_offer_profile}}},
                   5_000

    refute_receive {:sip_mockup, {:request_sent, :INVITE, _}}, 300
  end

  test "no media server to relay through: 503, and no agent is rung" do
    # The pool selector is out and the pool stopped (setup): the global env is
    # what media_connect reads, and it answers :unavailable.
    Application.put_env(:elixip2, :mediaserver, %{module: :unavailable})

    {_aor, bob_handset} = agent("bob-r5", "r5-bob")
    alice_tp = peer!(handset("alice", "r5-a"))
    _bob_tp = peer!(bob_handset)

    Mockup.inject(alice_tp, invite(@slug, "r5-a", "r5-call-1"))

    assert_receive {:sip_mockup, {:response_sent, 100, _}}, 5_000
    assert_receive {:sip_mockup, {:response_sent, 503, _}}, 5_000

    assert_receive {:queue_return, {:queue, :unavailable, %{reason: :no_media_server}}},
                   5_000

    refute_receive {:sip_mockup, {:request_sent, :INVITE, _}}, 300
  end
end
