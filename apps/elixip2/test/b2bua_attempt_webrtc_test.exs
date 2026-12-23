defmodule SIP.Test.B2bua.ClampQueue do
  @moduledoc """
  A `SIP.B2bua.TargetProvider` standing in for a call queue whose members carry
  a known WebRTC capability: it hands out the scripted answers — targets with
  their `webrtc:` leg opt — and records every `attempt_ended/3`.
  """
  use GenServer
  @behaviour SIP.B2bua.TargetProvider

  def start_link(answers), do: GenServer.start_link(__MODULE__, answers)

  @doc "What was reported back, oldest first."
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

defmodule SIP.Test.B2bua.AttemptWebrtcFlag do
  @moduledoc """
  The per-attempt `webrtc:` leg opt of a provider target (design
  docs/design/DESIGN-FRAMEWORK.md#58-offer-profiles): a target known never to do
  WebRTC is offered the bottom rung of the peer's `_if_supported` ladder
  straight away, and every target is clamped by its OWN flag against the base
  profile — which the clamp never rewrites.

  What the tests pin down:

    * the FIRST target is clamped too — the offer `setup_media/5` built before
      the provider was asked is rebuilt at the attempt's own top before the
      leg exists;
    * a clamped attempt has no rung left: its 488 goes straight to the provider
      hunt, not down a ladder;
    * the next target starts from the BASE ladder — clamped or whole, according
      to its own flag — never from the previous attempt's clamp;
    * the flag is inert where no offer is generated (signalling relay) and
      outranked by a `_required` profile;
    * a provider's garbage flag reads as absent and does not take the call down.

  Same harness as `SIP.Test.B2bua.OfferProfile`: a stub inbound dialog, real
  outbound legs on UDP mockup peers of this file's own, `MediaServer.Mockup` as
  the media plane, and a scripted provider.
  """
  use ExUnit.Case

  alias SIP.Test.Peers.Manual
  alias SIP.Test.Transport.Mockup

  alias SIP.B2bua.{Leg, Peer, Profile}
  alias SIP.Session.B2bua
  alias SIP.Test.B2bua.ClampQueue

  setup_all do
    :ok = SIP.Transac.start()
    :ok = SIP.Transport.Selector.start()
    :ok = SIP.Dialog.start()
    {:ok, _} = SIP.Session.ConfigRegistry.start()
    :ok
  end

  setup do
    B2bua.forget_event()
    {:ok, stub} = SIP.Test.B2bua.InboundDialogStub.start_link(self())

    ctx =
      SIP.Session.Media.use_mediaserver(
        %SIP.Context{dialogpid: stub},
        MediaServer.Mockup,
        "sip:localhost:8080"
      )

    on_exit(fn ->
      if Process.alive?(stub), do: GenServer.stop(stub)

      if is_pid(ctx.mediaserverpid) and Process.alive?(ctx.mediaserverpid) do
        MediaServer.Mockup.disconnect(ctx.mediaserverpid, force: true)
      end
    end)

    %{ctx: ctx}
  end

  # One mockup peer per test — see b2bua_offer_profile_test.exs for why.
  defp target(name) do
    %SIP.Uri{scheme: "sip:", userpart: "agent", domain: "#{name}.example.com", port: 5060}
    |> SIP.Uri.set_uri_param("unittest", "flag_#{name}")
  end

  defp arm!(name) do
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

  defp media_mode do
    {:mediaserver,
     inbound: [webrtc: :if_offered, media: :audio],
     outbound: [media: :audio],
     transcode: [audio: :avoid, video: :avoid]}
  end

  defp queue_peer(answers, opts \\ []) do
    {:ok, q} = ClampQueue.start_link(answers)
    on_exit(fn -> if Process.alive?(q), do: GenServer.stop(q) end)
    peer = struct(%Peer{provider: {ClampQueue, q}, fork: :serial, notify_progress: true}, opts)
    {peer, q}
  end

  # Relay a final that arrived on the leg's current initial transaction, the way
  # a scenario's `hunting` clause does.
  defp relay_final(ctx, code) do
    tid = B2bua.outbound_leg(ctx).initial_trans
    B2bua.note_event({:outbound, {code, %{response: code}, tid, self()}})
    B2bua.do_relay_reply(ctx, %{method: false, response: code, reason: nil, body: []})
  end

  defp offered_protocols(invite) do
    invite
    |> SIP.Session.extract_sdp()
    |> String.split(["\r\n", "\n"])
    |> Enum.filter(&String.starts_with?(&1, "m="))
    |> Enum.map(fn line -> line |> String.split(" ") |> Enum.at(2) end)
  end

  defp cseq(invite), do: invite.cseq |> hd()

  # "Nothing else was offered" cannot be a `refute_receive` on a sent INVITE: the
  # client transaction of an INVITE nobody answered retransmits on timer A, and
  # the mockup announces every send. What must not arrive is a DIFFERENT request
  # — another rung of the ladder carries another CSeq, which is exactly what
  # makes it distinguishable from a retransmission here too.
  defp refute_new_offer(previous, timeout \\ 500) do
    receive do
      {:sip_mockup, {:request_sent, :INVITE, req}} ->
        assert cseq(req) == cseq(previous), "a new offer went out (CSeq #{cseq(req)})"
        refute_new_offer(previous, timeout)
    after
      timeout -> :ok
    end
  end

  # ── Profile.attempt_ladder/2, pure ──────────────────────────────────────────

  test "attempt_ladder/2 clamps only a multi-rung ladder, and only on false" do
    assert Profile.attempt_ladder(:webrtc_if_supported, false) == [:avp]
    assert Profile.attempt_ladder(:avpf_if_supported, false) == [:avp]
    assert Profile.attempt_ladder(:webrtc_if_supported, true) == [:webrtc, :avpf, :avp]
    assert Profile.attempt_ladder(:webrtc_if_supported, nil) == [:webrtc, :avpf, :avp]
    # a _required profile is one rung: the flag outranks nothing
    assert Profile.attempt_ladder(:webrtc_required, false) == [:webrtc]
    assert Profile.attempt_ladder(:avp, false) == [:avp]
    # no profile: no offer is generated, the flag has nothing to act on
    assert Profile.attempt_ladder(nil, false) == []
  end

  # ── The first target ────────────────────────────────────────────────────────

  test "a first target carrying webrtc: false is offered the bottom rung straight away",
       %{ctx: ctx} do
    _a = arm!("flg1a")

    {peer, _q} =
      queue_peer([{:ok, target("flg1a"), [webrtc: false]}], profile: :webrtc_if_supported)

    ctx = B2bua.do_create_leg(ctx, inbound_invite(), peer, media_mode())

    assert ctx.lasterr == :ok
    assert_receive {:sip_mockup, {:request_sent, :INVITE, offer}}, 5_000
    assert offered_protocols(offer) == ["RTP/AVP"]
    assert %Leg{profile: :avp, profiles_left: []} = B2bua.outbound_leg(ctx)

    # No rung is left: a 488 is an ordinary refusal and goes straight to the
    # provider hunt — the queue is asked again, no AVPF offer is spent first.
    ctx = relay_final(ctx, 488)

    # No new offer goes out to the same target (a retransmission carries the
    # same CSeq; a ladder rung would carry a new one).
    refute_new_offer(offer)

    # The provider is asked again, has no more target, and the caller is
    # answered with the refusal.
    assert_receive {:outbound, {:serial_not_reachable, _uri, 488, _at}}, 2_000
    assert_receive {:outbound, {:serial_exhausted, _at}}, 2_000
    assert_receive {:replied, 488, _reason, _req, _fields}, 2_000

    B2bua.release_legs(ctx)
  end

  test "a first target without the flag walks the whole ladder", %{ctx: ctx} do
    _a = arm!("flg2a")

    {peer, _q} = queue_peer([{:ok, target("flg2a")}], profile: :webrtc_if_supported)

    ctx = B2bua.do_create_leg(ctx, inbound_invite(), peer, media_mode())

    assert_receive {:sip_mockup, {:request_sent, :INVITE, offer}}, 5_000
    assert offered_protocols(offer) == ["UDP/TLS/RTP/SAVPF"]
    assert %Leg{profile: :webrtc, profiles_left: [:avpf, :avp]} = B2bua.outbound_leg(ctx)

    B2bua.release_legs(ctx)
  end

  # ── Later targets: each clamped by its own flag against the base ────────────

  test "a later target carrying webrtc: false is offered the bottom rung, not the top",
       %{ctx: ctx} do
    _a = arm!("flg3a")
    _b = arm!("flg3b")

    {peer, q} =
      queue_peer(
        [
          {:ok, target("flg3a")},
          {:ok, target("flg3b"), [webrtc: false]}
        ],
        profile: :webrtc_if_supported
      )

    ctx = B2bua.do_create_leg(ctx, inbound_invite(), peer, media_mode())

    assert_receive {:sip_mockup, {:request_sent, :INVITE, first}}, 5_000
    assert first.ruri.domain == "flg3a.example.com"
    assert offered_protocols(first) == ["UDP/TLS/RTP/SAVPF"]

    # The first target refuses the whole ladder: webrtc → avpf → avp.
    ctx = relay_final(ctx, 488)
    assert_receive {:sip_mockup, {:request_sent, :INVITE, avpf}}, 5_000
    assert offered_protocols(avpf) == ["RTP/AVPF"]

    ctx = relay_final(ctx, 488)
    assert_receive {:sip_mockup, {:request_sent, :INVITE, avp}}, 5_000
    assert offered_protocols(avp) == ["RTP/AVP"]

    # Ladder bottomed out: this 488 is an ordinary refusal, the provider is
    # asked again, and the NEXT target is clamped by its own flag.
    ctx = relay_final(ctx, 488)

    assert_receive {:sip_mockup, {:request_sent, :INVITE, second}}, 5_000
    assert second.ruri.domain == "flg3b.example.com"
    assert offered_protocols(second) == ["RTP/AVP"]
    assert %Leg{profile: :avp, profiles_left: []} = B2bua.outbound_leg(ctx)

    assert Enum.any?(ClampQueue.outcomes(q), &match?({:rejected, _, 488}, &1))

    B2bua.release_legs(ctx)
  end

  test "a later target without the flag starts at the top again: the clamp is not baked into the peer",
       %{ctx: ctx} do
    _a = arm!("flg4a")
    _b = arm!("flg4b")

    {peer, _q} =
      queue_peer(
        [
          {:ok, target("flg4a"), [webrtc: false]},
          {:ok, target("flg4b")}
        ],
        profile: :webrtc_if_supported
      )

    ctx = B2bua.do_create_leg(ctx, inbound_invite(), peer, media_mode())

    assert_receive {:sip_mockup, {:request_sent, :INVITE, first}}, 5_000
    assert offered_protocols(first) == ["RTP/AVP"]

    # The clamped attempt has no rung left: its 488 goes straight to the hunt.
    ctx = relay_final(ctx, 488)

    assert_receive {:sip_mockup, {:request_sent, :INVITE, second}}, 5_000
    assert second.ruri.domain == "flg4b.example.com"

    # …and the second target is offered the TOP of the base ladder: what the
    # first device's flag said says nothing about this one.
    assert offered_protocols(second) == ["UDP/TLS/RTP/SAVPF"]
    assert %Leg{profile: :webrtc, profiles_left: [:avpf, :avp]} = B2bua.outbound_leg(ctx)

    B2bua.release_legs(ctx)
  end

  # ── Where the flag has nothing to act on ────────────────────────────────────

  test "the flag is inert on a signalling relay: no offer is generated", %{ctx: ctx} do
    _a = arm!("flg5a")

    {peer, _q} = queue_peer([{:ok, target("flg5a"), [webrtc: false]}])

    ctx = B2bua.do_create_leg(ctx, inbound_invite(), peer, false)

    assert ctx.lasterr == :ok
    assert_receive {:sip_mockup, {:request_sent, :INVITE, fwd}}, 5_000
    assert fwd.ruri.domain == "flg5a.example.com"
    assert %Leg{profile: nil, profiles_left: []} = B2bua.outbound_leg(ctx)

    B2bua.release_legs(ctx)
  end

  test "a _required profile outranks the flag", %{ctx: ctx} do
    _a = arm!("flg6a")

    {peer, _q} =
      queue_peer([{:ok, target("flg6a"), [webrtc: false]}], profile: :webrtc_required)

    ctx = B2bua.do_create_leg(ctx, inbound_invite(), peer, media_mode())

    assert_receive {:sip_mockup, {:request_sent, :INVITE, offer}}, 5_000
    assert offered_protocols(offer) == ["UDP/TLS/RTP/SAVPF"]
    assert %Leg{profile: :webrtc, profiles_left: []} = B2bua.outbound_leg(ctx)

    B2bua.release_legs(ctx)
  end

  test "a garbage flag reads as absent and does not take the call down", %{ctx: ctx} do
    _a = arm!("flg7a")

    {peer, _q} =
      queue_peer([{:ok, target("flg7a"), [webrtc: :maybe]}], profile: :webrtc_if_supported)

    ctx = B2bua.do_create_leg(ctx, inbound_invite(), peer, media_mode())

    assert ctx.lasterr == :ok
    assert_receive {:sip_mockup, {:request_sent, :INVITE, offer}}, 5_000
    assert offered_protocols(offer) == ["UDP/TLS/RTP/SAVPF"]
    assert %Leg{profile: :webrtc, profiles_left: [:avpf, :avp]} = B2bua.outbound_leg(ctx)

    B2bua.release_legs(ctx)
  end
end
