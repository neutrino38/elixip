# Back to back user agent function

## Introduction

Purpose: to forward incoming calls

A B2BUA terminates the incoming call and places a second one of its own, then
relays between the two for as long as they live. Unlike a proxy it stays a user
agent on both sides: it owns two dialogs, it can hang either of them up, and it
can put a media server in the middle.

In a scenario both dialogs are driven by **one** FSM:

- the **inbound** leg is the scenario's own dialog. Everything you already know
  keeps its meaning (`reply_invite*`, `last_uas_req()`, …) and its events arrive
  bare: `{:INVITE, req, trans, dlg}`;
- the **outbound** leg is created by `b2bua_forward/3` and its events arrive
  **tagged**: `{:outbound, {200, resp, trans, dlg}}`.

That is the whole discrimination rule, and it is syntactic — an `on_events`
clause tells the two apart by shape. The relay verbs take no direction: they act
on the *other* leg, whichever the matched event came from, so one clause says a
rule once and works in both directions.

Nothing is relayed unless the scenario says so.

We will consider three common use cases:

- a kamailio like SIP proxy scenario `direct-call.exs` where Alice calls Bob. No media relay invovled.
  Bob can have registered his SIP account on several devices. Its authenticated
  variant `direct-call-with-auth.exs` challenges Alice's INVITE first.
- A customer service: Alice calls in on a short number and the scenario `customer-service.exs` calls 
  several phone number serially.
- a WebRTC to SIP gateway scenario `webrtc-gw.exs` that takes a WebRTC call from a proxy and resend this call
  to the proxy using a mediaserver to translate the bitstream.

> The FSL reference is [FSL.md](FSL.md). The design document, which answers *why*
> rather than *how to use*, is
> [docs/design/DESIGN-FRAMEWORK.md#5-b2bua](docs/design/DESIGN-FRAMEWORK.md#5-b2bua). Two reference
> scenarios ship with elixip and are worth reading as a pair — same call, same
> states, and the difference between the files is what a media server costs:
> [`b2bua_basic.exs`](apps/elixip2/scenarios/b2bua_basic.exs) and
> [`b2bua_media.exs`](apps/elixip2/scenarios/b2bua_media.exs).

## Main functions provided by B2BUA

`use SIP.Scenario` pulls them in — there is nothing to opt into. A B2BUA is an
incoming-call scenario, so it declares `uas(:invite)`.

Like the other FSL verbs they rebind the scenario context in place: they return
nothing, and their verdict is read from `sip_ctx.lasterr` (`:ok`, or a
`{:b2bua, …}` tuple naming what failed).

**Teardown is automatic.** However the scenario ends — success, failure, crash,
controller shutdown — an attempt still ringing is CANCELled, an established leg
is BYEd, and every relayed request still unanswered gets a final response on the
leg it came from. A scenario never unwinds its legs by hand.

### Creating the outbound leg

```elixir
b2bua_forward(req, peer, media, opts \\ [])
```

`req` is the inbound request, `peer` says where the second call goes, `media` is
`false` or `{:mediaserver, …}`. `opts`: `:timeout` (dialog lifetime in seconds),
`:useragent`.

Nothing is sent when it fails: the request cannot create a dialog, a leg already
exists, `Max-Forwards` is exhausted (`{:b2bua, :too_many_hops}` → answer `483`),
or there is no target.

A binary or a `%SIP.Uri{}` is shorthand for a one-target peer. The full form:

| Field | Default | Meaning |
|---|---|---|
| `uris` | `[]` | Ordered target list (binaries or `%SIP.Uri{}`, possibly already carrying their destination). Exclusive with `provider` |
| `use_srv` | `false` | Resolve each target through DNS SRV (RFC 3263). SRV multiplicity is a failover list, always tried in order |
| `fork` | `:none` | `:none` — one attempt, no failover; `:serial` — walk the list on a retryable refusal; `:parallel` — each entry of `uris` is a *rung*, and a nested entry is a group rung all at once |
| `ruri` | `:peer` | `:peer` rewrites the forwarded R-URI to the target (mandatory to reach a registered contact); `:keep` preserves it and only *routes* to the target (trunk / gateway) |
| `retry_on` | `nil` | Which finals make a serial hunt move on: a list of codes and/or ranges. Default `400..599`; `487` never retries |
| `provider` | `nil` | `{module, server}` handing out targets one at a time instead of `uris` |
| `profile` | `nil` | The media profile the callee is offered, and the ladder walked if it refuses. Needs a media server — see [Offer profiles](#offer-profiles) |
| `fallback_on` | `nil` | Which finals walk that ladder down instead of ending the attempt. Default `[488]` |
| `notify_progress` | `false` | Surface the hunt's progress as `{:outbound, …}` events |
| `outbound_proxy` | `nil` | Per-peer next hop, winning over the global `:proxyuri` |

Forking creates branches **inside** the leg's dialog, never a second leg — a hunt
over ten devices is one outbound dialog, and nothing above it notices how many
were tried. That holds for `:parallel` too: the first `2xx` wins the rung, the
losers are CANCELled, and the caller gets one final response.

### Relaying

```elixir
b2bua_forward(req)          # a request, onto the other leg
b2bua_forward_reply(resp)   # a response, back onto the leg its request came from
b2bua_reply(req, code, reason \\ nil, upd_fields \\ [])   # answer here, relay nothing
```

`b2bua_forward/1` re-addresses the request wholesale — Call-ID, CSeq, tags, route
set, Contact — so nothing dialog-scoped from one leg reaches the other. ACK and
CANCEL are translated onto the correlated INVITE transaction rather than re-sent.

`b2bua_forward_reply/1` finds the leg through the correlation established when
the request was forwarded, and puts **our** Contact in a `2xx`/`3xx` to an INVITE.

`b2bua_reply/3..4` answers on the leg the matched event came from. The `487`
after a CANCEL is automatic; `100 Trying` is not.

```elixir
b2bua_reply_on(leg, req, code, reason \\ nil, upd_fields \\ [])   # answer on :caller or :callee
```

`b2bua_reply_on/3..5` names the leg instead. It is the answer to a request a
block handed back — `bridge/1`'s `{:bridge, :request, %{leg: leg, req: req}}`,
below — since the event matched then is the block's return, which came from no
leg. A body goes in `upd_fields` as a part list:
`body: [%{contenttype: "application/captioning+xml", data: xml}]`.

#### Answering an in-dialog request instead of relaying it

`bridge/1` relays every in-dialog request. A script that must answer some of
them itself names them in `:intercept`, as `{leg, method, content_type}`:

```elixir
state connected do
  bridge(args: %{media: @media, intercept: [{:caller, :INFO, "application/captioning+xml"}]})

  on_events do
    {:bridge, :request, %{leg: leg, req: req}} ->
      b2bua_reply_on(leg, req, 200, "OK", body: [%{contenttype: @ct, data: answer}])
      goto(connected_again, "INFO answered")
    # …
  end
end

state connected_again do
  bridge(resume: true)
  # the same arms
end
```

- `leg` is `:caller` or `:callee`; `content_type` is compared without its
  parameters and without case, or is `:any`.
- Only the methods the default relay carries can be intercepted — INFO,
  MESSAGE, NOTIFY, REFER… INVITE, UPDATE, ACK and BYE have rules of their own in
  the block and are never handed back.
- A request matching nothing crosses as before; a script without `:intercept`
  sees no change.
- Between the return and `bridge(resume: true)` nothing relays, as after an
  interruption: the script's work there is the scale of a lookup, not of a
  decision.

```elixir
b2bua_send_BYE()   # hang the outbound leg up on our own initiative
```

### Challenging the caller

```elixir
b2bua_challenge(req, params, code \\ 407)   # 407 + Proxy-Authenticate, or 401
```

Answers `req` on the leg it came from with a digest challenge — `params` being the
challenge the application built (`Kelix.Auth.challenge_params/2` mints the
stateless nonce, `qop=auth` and `stale`). The header follows the code: a `401`
carries `WWW-Authenticate`, a `407` `Proxy-Authenticate`.

`407` is the default because that is what deployed UAs expect of the server
routing their calls — a B2BUA is formally a UAS, and many phones will not retry a
`401` on an INVITE.

The authentication backend decides *that* a challenge is owed and never composes
a response; the scenario composes it. See `direct-call-with-auth.exs` below.

### Hunting several targets

```elixir
b2bua_hunting?()          # true while the search is still walking targets
b2bua_cancel_forward()    # stop searching: CANCEL what rings, drop the rest
b2bua_try_next()          # give up on this target, ask the provider for the next
b2bua_ring_timeout()      # ms the provider asked for this target, or nil
```

A refusal from one target of a serial hunt is not the answer to the call — it is
the answer of one device. `b2bua_forward_reply/1` swallows it and tries the next
target by itself, so `b2bua_hunting?/0` is how a scenario tells "this device said
no" from "the call is over".

Relaying the caller's CANCEL and stopping the search are two different things,
and both are usually wanted: `b2bua_forward(req)` tells the *callee* to stop
ringing, `b2bua_cancel_forward()` tells the *search* to stop looking.

The last two need a `provider:` peer — with a static list there is nothing to
ask, its refusals already walk it.

### Media

The third argument of `b2bua_forward/3`:

- **`false`** — signalling relay. The SDP bodies cross verbatim and the two
  endpoints talk to each other directly. Nothing to configure, no media server.
- **`{:mediaserver, opts}`** — both legs terminate their media on the server. The
  bodies that cross are **ours** in both directions and neither side ever sees
  the other's SDP. The scenario must `media_connect()` first.

```elixir
@media {:mediaserver,
        inbound:  [webrtc: :yes, media: :audio_video],
        outbound: [webrtc: :no,  media: :audio_video],
        transcode: [audio: :avoid, video: :force]}
```

`inbound:` / `outbound:` say how each leg terminates its media — `webrtc:` takes
`:yes`, `:no`, `:if_offered` or `:no_avp`, and this is where a gateway is
expressed.

`early_media:` says what a `18x` carrying the callee's SDP is worth. By default
it is worth nothing: the body is dropped and the provisional relayed without it,
because the caller's answer comes from the media server and committing it on a
`1xx` would pin the call to the target that sent it — which is what leaves a hunt
free to move on. With `early_media: true` the framework does the `2xx`
choreography one exchange earlier — the callee's early answer goes to its
endpoint, the legs are attached, and the caller receives OUR answer — so a
network ringback or a gateway announcement is audible while it rings. Nobody is
told the call is answered, so no RTP watchdog is armed on a leg still ringing.

```elixir
@media {:mediaserver,
        inbound:  [webrtc: :no, media: :audio_video],
        outbound: [webrtc: :no, media: :audio_video],
        early_media: true}
```

For the services placed in front of a gateway, where the announcement IS what
the caller called for. Leave it out everywhere else.

An absence and a failure are two different things here. A `18x` with no SDP is
an absence: the provisional crosses stripped, as by default. A media server that
refuses the callee's early description, or a bridge that cannot be built, is
this call's media path: the framework CANCELs the attempt and relays nothing,
because the `2xx` would break on the same failure one exchange later. The `487`
travels the ordinary path — a serial hunt moves to the next target, and the
caller gets a final response either way.

`transcode:` is a policy per media, and what it selects is a **codec for both
legs at once** — the two legs of a B2BUA cannot be negotiated independently:

- **`:avoid`** *(default)* — the first codec the caller offered that the callee
  also answered, for both legs. Same codec on both sides means packets cross
  without being re-encoded.
- **`:force`** — each leg keeps the head of **its own** list, so each peer is
  served the codec **it** asked for whatever the other settled on.
- **`:forbid`** — the same selection as `:avoid`, but no common codec **fails**
  the media rather than converting it.

Careful with two things this wording used to get wrong. `:force` does not mean
"always convert": when the two heads happen to be the same codec, nothing is
converted. And `:avoid` does not attach the two endpoints directly — a converter
stays in the path and decides *per packet*, forwarding untouched while the legs
agree, which is what lets it follow a peer that switches codec mid-stream.
`:forbid` is the only policy that gets a direct attachment.

`speech:` puts a **SpeechProcessor** between the legs, for a deaf caller and a
hearing callee: what one leg types is spoken to the other, and what one leg
says is written to the other as T.140. It carries audio and text; video stays
endpoint to endpoint. The options are per leg, and each one describes that
leg's own voice and typing:

```elixir
@media {:mediaserver,
        inbound:  [webrtc: :no, media: :tc],
        outbound: [webrtc: :no, media: :audio_video],
        speech: [inbound:  [speak: true, voice: "fr"],
                 outbound: [transcribe: true]]}
```

- **`transcribe: true`** — this leg's voice goes as text to the other leg.
  `events: true` also delivers it to the scenario as
  `{:speech_recognized, text, final}` on this leg.
  `half_duplex: true` pauses the recognition while the synthesis speaks to
  this leg: the remedy for a hands-free phone that echoes it back.
- **`speak: true`** — this leg's typing is spoken to the other leg, in `voice`
  (an alias of the speech-server configuration; empty for the language's
  default). A phrase leaves on `.`, `?`, `!`, `:` or `…`, at the end of a line,
  or on a blank once more than five words wait — never on a pause, which
  would cut a word. A backspace into text already said stops the voice and
  says "Correction" at once (unless `announce_corrections: false`); the
  touched phrase is said again once the line is stable for 2 s.

Text goes onto the SpeechProcessor on each leg that carries it, and only one
leg needs to. A callee that declines the text (port 0) still has its voice
written to the caller, and the caller's answer keeps its text section. Whether
the caller must offer text is the scenario's call: `call-captioning.exs`
answers 488 when it does not.

The SpeechProcessor decodes all the audio it carries, so `speech:` implies
`transcode: [audio: :force]`: each leg is answered with the head of its own
list. With `transcode: [audio: :forbid]` the call fails with
`{:speech_needs_audio_transcoding, :forbid}`.

Whether speech is available is asked **before anything is dialled**
(`MediaServer.speech_available/1`). The media server answers: it knows whether
speech-server responds, and whether Mistral behind it does. When speech is not
available — no `--speech-url`, speech-server stopped, Mistral down or refusing
the key — nothing is dialled and a warning names the reason. `lasterr` is then
`{:b2bua, :media_setup_failed, {:speech_unavailable, reason}}`,
`b2bua_speech_unavailable/0` returns `reason`, and `SBB.Call` answers
`503 Speech Processing Unavailable`. A SpeechProcessor that the media server
cannot create when the callee answers gives the same 503, not a 488: the
failure is ours, not the offer's.

Speech lost later does **not** fail the call. This covers a stream that does not
open (`{:speech_error, reason}`) and a stream that goes down
(`{:speech_service, function, :down, reason}`), on the leg concerned. The audio
and text relays keep working, the media server reopens the stream on its own,
and `SBB.Call.Bridge` logs the loss and the return. Contract: mediaserver
`docs/JSR-309-API.md` §6.13.

`transcode:` is the only lever that can fail a media. Two others steer which
codec is used without ever failing anything, and **each one belongs on a named
line of the tuple** — they are not interchangeable:

- **`video_codec:` / `audio_codec:` / `text_codec:` are active on `outbound:`.**
  That is the leg we OFFER on, and there the list is a **hard bound**: nothing
  outside it is ever offered to the callee, whatever `transcode:` then does to
  the order.

  ```
  outbound: [video_codec: ["H264"]]  ->  m=video 22002 RTP/AVP 99
  outbound: []           (default)   ->  m=video 22002 RTP/AVP 110 99 107
  ```

  The callee cannot pick AV1 or VP8: it never saw them. The same list is then
  what we read the callee's answer against.

- **`prefer_codecs:` is active on `inbound:`.** That is the leg we ANSWER on,
  and there we may only reorder: `prefer_codecs: [video: ["H264"]]` moves H.264
  to the head of the answer the caller reads, which is what a well-behaved
  caller then sends.

```elixir
@media {:mediaserver,
        inbound:  [webrtc: :if_offered, media: :tc,
                   prefer_codecs: [video: ["H264"]]],
        outbound: [webrtc: :no, media: :tc,
                   video_codec: ["H264"]],
        transcode: [audio: :avoid, video: :avoid]}
```

Misplacing one is silent: neither warns. `video_codec:` on `inbound:` does
nothing — where the caller offers and we answer, the offer is the menu and the
media server arbitrates. So a scenario that must be *sure* of the codec on the
**inbound** leg has only `transcode: [video: :forbid]`; on the **outbound** leg,
`video_codec:` is that certainty.

**👉 The full rules, the use cases and the RFC index are in
[CODEC-NEGOTIATION.md](CODEC-NEGOTIATION.md)** — including
[what a scenario may state](CODEC-NEGOTIATION.md#8-a-scenario-states-a-preference-not-a-capability),
WebRTC gateways, real-time text, and what happens when a media is added or
withdrawn mid-call.

The bridge is **automatic**: `b2bua_forward_reply/1` builds it when it relays the
`2xx`, the first moment both SDPs are known.

```elixir
b2bua_bridge(opts \\ [])   # wire the legs together ahead of the 2xx (early media)
b2bua_unbridge()           # take the media path down without ending the call
b2bua_media_error()        # why the media plane failed, or nil
b2bua_speech_unavailable() # why speech processing failed this call, or nil
b2bua_answer_unbridgeable?() # the 2xx just relayed went out as a refusal
```

A `2xx` whose media cannot be bridged reaches the caller as a `488`, so it
reads as one device refusing rather than as the call failing. When the
SpeechProcessor is what failed, it is a `503 Speech Processing Unavailable`.
`b2bua_media_error/0` is where the reason is, since the relay that followed
succeeded and `lasterr` truthfully says `:ok`. After `b2bua_forward_reply/1` of
a 2xx, `b2bua_answer_unbridgeable?/0` says this happened: no ACK will follow.

#### Offer profiles

`inbound:` and `outbound:` say how each leg terminates its media, which works
when you know what the far end speaks. When you do not — a gateway calling
whatever phone the proxy points at — `%Peer{profile:}` offers one and walks a
ladder down when the callee refuses:

| profile | offered | on a refusal |
|---|---|---|
| `:webrtc_required` | DTLS-SRTP / RTP-SAVPF, ICE, rtcp-mux | the attempt failed |
| `:webrtc_if_supported` | same | fall back one rung |
| `:avpf_required` | `RTP/AVPF` | the attempt failed |
| `:avpf_if_supported` | same | fall back one rung |
| `:avp` | plain `RTP/AVP` | the attempt failed (nothing below) |
| `nil` (default) | whatever `outbound:` says | never |

A fallback is a **new INVITE to the same target**, on a new CSeq and carrying an
offer built by a fresh endpoint on the media server: a local description belongs
to the endpoint that made it, so another profile means another endpoint. The hunt
only moves to the next *target* once the ladder has bottomed out, and each new
target starts at the top of it again — what one phone refused says nothing about
the next one.

A provider target may know more than the peer does: its attempt options carry
`webrtc: false` when the device never does WebRTC, and that attempt is offered
the bottom rung straight away — the ladder clamped for that attempt only, the
base profile untouched for the next target (`SIP.B2bua.Profile.attempt_ladder/2`).
A `_required` profile outranks the flag, and with no profile there is no offer to
clamp.

Two things a scenario owes for this to work: leave `webrtc:` out of `outbound:`
(writing it there fixes what the ladder is there to discover), and ask
`b2bua_hunting?/0` before concluding anything on a `>= 300` — a relayed 488 with
a rung left means the call is still being placed. Both are done in
`scenarios/webrtc-gw.exs`.

The media plane is call-scoped — one server connection, two endpoints — so the
server going away takes the **call** down, not one leg:

```elixir
{:ms_event, _ref, {:media_timeout, media}}  # one media went quiet
{:ms_event, _ref, :media_lost}              # every negotiated media is silent
{:ms_event, _ref, :server_disconnected}     # the media plane is gone
```

Release with `media_cleanup_ressources()` on the way out, not `media_stop()`:
only the former skips dead handles and releases both legs.

### Re-offers on an established call

```elixir
b2bua_reoffer_kind(req)     # :hold | :resume | :media_change
                            # | :address_change | :no_sdp | :no_change | :unknown
b2bua_reply_reoffer(req)    # answer it here, relay nothing
```

A re-INVITE or an UPDATE carries several different intentions. With a media
server in the middle two of them concern nobody but us: a peer that merely
**moved** (a new `c=`, a new port, an ICE restart) has changed nothing the far
end can see, because our endpoint did not move — and a session-timer refresh
carries no offer at all.

| Kind | What changed | Usual policy |
|---|---|---|
| `:hold` / `:resume` | `a=sendonly`, `a=inactive`, `c=0.0.0.0`, and back | relay |
| `:media_change` | a media added or withdrawn, a codec list narrowed, a direction changed | relay |
| `:address_change` | `c=`, a port, ICE credentials, a DTLS fingerprint | answer here |
| `:no_sdp` | no body — a session-timer refresh | answer here |
| `:no_change` | the same offer again | answer here |
| `:unknown` | nothing to compare against, or an unparseable SDP | relay |

Name what is absorbed and relay the rest — that way `:unknown` falls on the safe
side. In signalling mode all of them relay: the SDP belongs to the endpoints.

`b2bua_reply_reoffer/1` needs a media server. An offerless re-INVITE is answered
with an offer of ours, whose answer arrives in the ACK; that ACK is absorbed, so
the scenario keeps its single ACK clause. A media server that refuses the new
description leaves the call as it was and the re-offer gets a `488`.

## Scenario direct-call.exs

> Ships as [`apps/kelixip/scripts/direct-call.exs`](apps/kelixip/scripts/direct-call.exs).
> It is a kelixip script rather than an elixipp scenario: it asks the registrar
> module where the subscriber is.

Alice calls Bob; the registrar says where Bob is; the call is relayed there over
a second dialog we own. This is kamailio's `lookup("location"); t_relay()` done
as a B2BUA — and the difference is that we stay in the signalling path for the
whole call, so we can be told to hang up, and can meter.

Bob may be registered on several devices. They are **alternatives**, not a group
to ring together, and the registrar already ordered them by `q` — by which one
Bob wants tried first. So one leg, `fork: :serial`, and the hunt walks them.

The establishment of the outbound leg is a **service building block**: `use
SBB.Call` brings in `call/1`, which owns everything from forwarding the INVITE to
the ACK that confirms the answer — including the cancel race of RFC 3261 §16.7,
where a device picks up a fraction of a second after the caller has given up. The
script says where to call and what each outcome means; the sequence in between is
written once, in `:elixip2`, and shared. See
[FSL.md](FSL.md#service-building-blocks-sbb).

```elixir
defmodule Kelix.DirectCall do
  use SIP.Scenario
  use SBB.Call

  uas(:invite)

  # Refuse to load when the location service is absent, instead of failing on
  # the first INVITE.
  config(uses_modules: [:registrar])

  state initial_state do
    goto(wait_invite)
  end

  # The {:INVITE, …} that created this instance is already in our mailbox.
  state wait_invite do
    on_events do
      {:INVITE, req, _trans, _dlg} ->
        b2bua_reply(req, 100, "Trying")
        goto(place_call, "INVITE received")

      {:dialog_terminated, _dlg, _reason} ->
        scenario_aborted("caller vanished before the INVITE")
    after
      60_000 -> scenario_failure("no INVITE received")
    end
  end

  # Where is Bob? The MODULE says where the AOR is and hands back a peer; the
  # SCRIPT decides what SIP each outcome means. Nothing is rescued here — a
  # module that faults raises, and the scenario runner logs it and fails the
  # scenario, which is more readable than an error mapped twice.
  #
  # `call/1` is everything between "forward this INVITE" and "the call is up or
  # over": the provisionals, the serial hunt over Bob's devices, the caller
  # giving up, the cancel race, the ACK. What stays here is what only this script
  # can answer — whether an outcome is a success, a failure or an abort.
  state place_call do
    req = last_uas_req()

    case Kelix.Mod.Registrar.targets(ctx_get(:domain), req) do
      {:ok, peer} ->
        call(args: %{peer: peer, request: req})

        on_events do
          {:call, :connected, _} ->
            goto(connected, "call established")

          {:call, :rejected, %{code: code}} ->
            scenario_success("Bob answered #{code}")

          # A call answered a fraction of a second after its cancellation is a
          # real event, and the difference between "abandoned" and "answered then
          # hung up" is one somebody bills on.
          {:call, :cancelled, _} ->
            scenario_success("caller cancelled, callee confirmed")

          {:call, :answered_after_cancel, _} ->
            scenario_success("callee answered after the cancellation; hung up")

          {:call, :caller_hung_up, _} ->
            scenario_success("caller hung up before answer")

          {:call, :caller_gone, %{reason: reason}} ->
            scenario_aborted("caller vanished while it rang: #{inspect(reason)}")

          {:call, :timeout, _} ->
            scenario_success("Bob never answered")

          {:call, :failed, %{reason: reason}} ->
            scenario_failure("call setup failed: #{reason}")
        end

      :notfound ->
        b2bua_reply(req, 480, "Temporarily Unavailable")
        scenario_success("Bob is registered nowhere right now")

      :no_aor ->
        b2bua_reply(req, 400, "Bad Request")
        scenario_success("the INVITE names no AOR")

      :unavailable ->
        b2bua_reply(req, 500, "Location Service Unavailable")
        scenario_failure("the location service could not answer")
    end
  end

  # The call is up. `bridge/1` is the relay: every arm of the state this replaces
  # was a forward and a stay, in-dialog traffic in both directions, down to the
  # ACK a re-INVITE's 200 owes back. What is left here is the end of the call.
  state connected do
    bridge()

    on_events do
      {:bridge, :caller_hung_up, _} ->
        scenario_success("call relayed and ended: caller hung up")

      {:bridge, :callee_hung_up, _} ->
        scenario_success("call relayed and ended: callee hung up")

      {:bridge, :max_duration, _} ->
        scenario_success("maximum call duration reached")

      # Neither can happen in this script — there is no media plane, and nothing
      # asks for the call back — but an outcome nobody matches leaves the machine
      # waiting on an `after` that is not there. Saying so beats hanging.
      {:bridge, :media_lost, %{reason: reason}} ->
        scenario_failure("media plane gone from a call that has none: #{reason}")

      {:bridge, :interrupted, %{message: message}} ->
        scenario_failure("bridge interrupted with nothing to do: #{inspect(message)}")
    end
  end

  on_shutdown do
    # Both legs are wound down by the automatic teardown; there is nothing left
    # to do here but say why we stopped.
    scenario_aborted("B2BUA stopped gracefully")
  end
end
```

What is worth noticing:

- **There is no lookup helper.** `targets/2` hands back a `%SIP.B2bua.Peer{}`
  already carrying the policy a registered AOR implies: `ruri: :peer` (a
  registered contact is reached by asking for it *by name* — routing Alice's
  unchanged R-URI at the device would arrive asking for the AOR, which the device
  does not answer to), `use_srv: false` (the contacts already carry the flow they
  registered over; resolving them again would undo it) and `fork: :serial` over
  the devices in descending `q`. A script wanting something else edits the struct
  it got: `%{peer | fork: :none}`.
- **Each error atom maps to one SIP answer** — that is why there are three of
  them rather than one `{:error, reason}`. The reason behind `:unavailable` is
  logged by the module.
- **Nothing is rescued.** A module that faults raises, the scenario runner logs
  the exception and fails the scenario. Mapping it to a response *here* as well
  would say the same thing twice, less readably.
- **`b2bua_hunting?/0` in `proceeding`** is the whole multi-device story. Without
  it, Bob's laptop answering `486 Busy` would be relayed to Alice as the answer
  of the call while the hunt kept ringing his desk phone.
- **`place_call` has no `on_events`.** A state may simply decide and `goto`;
  the lookup happens once, not on every event.

## Scenario direct-call-with-auth.exs

> Ships as
> [`apps/kelixip/scripts/direct-call-with-auth.exs`](apps/kelixip/scripts/direct-call-with-auth.exs).
> Same call as above, with the caller's INVITE authenticated first — kamailio's
> `proxy_authenticate(); lookup("location"); t_relay()`.

Authentication is **three states in front of the call**, not a complication of the
call: everything from `place_call` on is `direct-call.exs`.

> This variant still carries the establishment states inline, where
> `direct-call.exs` above now calls `SBB.Call`'s `call/1`. It adopts the block
> next — see the phase plan in
> [docs/design/DESIGN-SBB.md](docs/design/DESIGN-SBB.md).

```elixir
  config(uses_modules: [:registrar, :auth_db])

  state wait_invite do
    on_events do
      {:INVITE, req, _trans, _dlg} ->
        b2bua_reply(req, 100, "Trying")
        goto(authenticate_caller, "INVITE received")
      # … as in direct-call.exs
    end
  end

  # Who is calling? A state with no on_events: it decides and moves on.
  state authenticate_caller do
    req = last_uas_req()

    case Kelix.Mod.AuthDb.authenticate(req, sip_ctx.domain) do
      {:ok, identity} ->
        SIP.Scenario.Monitor.note_account(identity.user)
        goto(place_call, "INVITE authenticated as #{identity.user}")

      {:requireauth, stale} ->
        params =
          Kelix.Auth.challenge_params(sip_ctx.domain,
            stale: stale,
            algorithm: Kelix.Mod.AuthDb.challenge_algorithm()
          )

        b2bua_challenge(req, params, 407)
        goto(wait_credentials, if(stale, do: "407 stale", else: "407 challenge"))

      {:reject, code, reason} ->
        b2bua_reply(req, code, reason)
        goto(wait_credentials, "#{code} #{reason}")
    end
  end

  # The challenged INVITE comes back with credentials, on the same dialog: same
  # Call-ID, a new CSeq, no To tag.
  state wait_credentials do
    on_events do
      {:INVITE, req, _trans, _dlg} ->
        b2bua_reply(req, 100, "Trying")
        goto(authenticate_caller, "INVITE re-submitted")

      {:CANCEL, _req, _trans, _dlg} ->
        scenario_aborted("caller cancelled the challenged call")

      {:dialog_terminated, _dlg, _reason} ->
        scenario_success("caller gave up on the challenge")
    after
      32_000 -> scenario_success("no credentials came back")
    end
  end
```

What is worth noticing:

- **The module decides, the script composes.** `authenticate/3` answers a verdict
  and never a SIP message; the script is what turns `{:requireauth, stale}` into a
  `407` and `{:reject, 403, _}` into a refusal. The script, symmetrically, never
  reads an `Authorization` header.
- **`last_uas_req()` is the request being authenticated**, and that matters twice
  here: it is the *last* INVITE received — the one carrying the credentials — never
  the challenged one. Nothing is carried from state to state by hand.
- **A `403` does not end the instance.** The dialog outlives the scenario instance,
  so an instance that ended still matches the next INVITE of that Call-ID and casts
  it to a dead process — the client would then get no answer at all. A refusal is
  one request's verdict, not the end of the conversation; the `after` in
  `wait_credentials` is what eventually ends it.
- **The algorithm is passed to the challenge.** The stored secret was salted with
  one hash, so the challenge must name that one (`challenge_algorithm/0`) — a
  challenge advertising MD5 against a sha256 base re-challenges for ever.
- **Nothing in-dialog is re-authenticated.** The dialog was authenticated when it
  was created; challenging a re-INVITE mid-call breaks UAs and proves nothing new
  (`Kelix.Mod.AuthDb.challengeable?/1` states the rule).

## Scenario customer-service.exs

> Ships as
> [`apps/elixip2/scenarios/customer-service.exs`](apps/elixip2/scenarios/customer-service.exs).

Alice calls a short number. Behind it there is no registered device but a list of
phone numbers to try, in order, until one picks up.

The scenario is the one above with two states changed: the targets are a static
list instead of a lookup, and the ending says "nobody was reachable" rather than
"Bob refused". Everything from `wait_ack` on is the shape every B2BUA scenario
shares, elided here and written out in the shipped file.

```elixir
defmodule B2BUA.CustomerService do
  use SIP.Scenario

  uas(:invite)

  config(
    domains: :any,
    # tried in this order; the first one that answers takes the call
    agents: [
      "sip:+33140000001@trunk.example.com",
      "sip:+33140000002@trunk.example.com",
      "sip:+33612345678@trunk.example.com"
    ],
    trunk: "sip:trunk.example.com:5060"
  )

  state initial_state do
    goto(wait_invite)
  end

  state wait_invite do
    on_events do
      {:INVITE, req, _trans, _dlg} ->
        b2bua_reply(req, 100, "Trying")
        # A caller on a queue-like service expects to hear something.
        b2bua_reply(req, 180, "Ringing")

        peer = %SIP.B2bua.Peer{
          uris: ctx_get(:agents),
          fork: :serial,
          # 486 Busy and 480 Unavailable mean "try the next one"; 603 Decline is
          # this service refusing the call, and stops the hunt.
          retry_on: [408, 480, 486, 500..599],
          # the trunk is the next hop for every one of them
          outbound_proxy: ctx_get(:trunk),
          notify_progress: true
        }

        b2bua_forward(req, peer, false)

        if ctx_get(:lasterr) == :ok do
          goto(proceeding, "hunting the agents")
        else
          b2bua_reply(req, 500, "Server Internal Error")
          scenario_failure("cannot place the call: #{inspect(ctx_get(:lasterr))}")
        end
    after
      60_000 -> scenario_failure("no INVITE received")
    end
  end

  state proceeding do
    on_events do
      # notify_progress: true — the hunt says which number it is on. Useful to
      # log, to meter, or to feed a supervision screen.
      {:outbound, {:serial_attempting, uri, _at}} ->
        goto(loop, "calling #{uri}")

      {:outbound, {:serial_not_reachable, uri, code, _at}} ->
        goto(loop, "#{uri} did not take it (#{inspect(code)})")

      {:outbound, {:serial_exhausted, _at}} ->
        goto(loop, "no agent left to try")

      # 18x from an agent: relayed, but Alice already heard our 180. Relaying a
      # 183 with SDP would pin the call to that agent, which the hunt has not
      # decided yet.
      {:outbound, {code, resp, _trans, _dlg}} when code in 101..199 ->
        b2bua_forward_reply(resp)
        goto(loop, "provisional #{code}")

      {:outbound, {200, resp, _trans, _dlg}} ->
        b2bua_forward_reply(resp)
        goto(wait_ack, "an agent took the call")

      {:outbound, {code, resp, _trans, _dlg}} when code >= 300 ->
        b2bua_forward_reply(resp)

        if b2bua_hunting?() do
          goto(loop, "#{code}, next agent")
        else
          # The list is exhausted: this final IS the answer of the call.
          scenario_success("no agent available (#{code})")
        end

      {:CANCEL, req, _trans, _dlg} ->
        b2bua_cancel_forward()
        b2bua_forward(req)
        scenario_aborted("caller cancelled")

      {:BYE, req, _trans, _dlg} ->
        b2bua_cancel_forward()
        b2bua_reply(req, 200, "OK")
        scenario_success("caller hung up while we were hunting")
    after
      # The whole hunt, not one agent — see below.
      120_000 ->
        b2bua_cancel_forward()
        b2bua_reply(last_uas_req(), 408, "Request Timeout")
        scenario_failure("nobody answered")
    end
  end

  # wait_ack, connected, wait_far_bye_ok and on_shutdown: the states every B2BUA
  # scenario shares, as in direct-call.exs above.
end
```

What is worth noticing:

- **`retry_on` is where the business rule lives.** The default (`400..599`) walks
  the list on any refusal. Naming the codes instead is what makes `603 Decline`
  mean "this service says no" and end the hunt, while `486` merely means "this
  agent is on another call".
- **`outbound_proxy`** sends all three numbers through the trunk without touching
  their URIs. The R-URI still asks for the number; only the next hop changes.
- **`notify_progress: true`** turns the hunt from a silent mechanism into events.
  It is off by default: a scenario that did not ask should not receive framework
  bookkeeping it might relay by accident to Alice.
- **The `after` bounds the whole hunt, not one agent.** With a static list there
  is no per-target ring timeout: the hunt moves on when a target *refuses*, not
  when it merely keeps ringing. Ringing each agent for 15 s and then moving on
  needs a `provider:` peer, which hands out targets one at a time:

  ```elixir
  peer = %SIP.B2bua.Peer{provider: {MyQueue, queue_pid}, fork: :serial}
  ```

  ```elixir
  after
    b2bua_ring_timeout() || 15_000 ->
      b2bua_try_next()          # this agent did not pick up; ask for another
      goto(loop, "next agent")
  end
  ```

  The provider implements `SIP.B2bua.TargetProvider`: `next_target/3` answers
  `{:ok, uri}`, `{:ok, uri, ring_timeout: ms}`, `{:wait, ms}` (nobody free —
  Alice waits and we ask again later) or `:exhausted`; `attempt_ended/3` tells it
  how the attempt it handed out ended, which is what releases the reservation it
  made — including `:abandoned` when Alice gives up. The attempt options may
  also carry `aor:` (the served AOR the leg is stamped with) and `webrtc:` —
  `false` clamps the peer's `_if_supported` offer ladder to its bottom rung for
  that attempt only: a target known never to do WebRTC is offered plain RTP
  straight away. See [Offer profiles](#offer-profiles).

## Scenario webrtc-gw.exs

> Ships as [`apps/elixip2/scenarios/webrtc-gw.exs`](apps/elixip2/scenarios/webrtc-gw.exs).

A browser calls in through the proxy over WebRTC — DTLS-SRTP, ICE, `RTP/SAVPF`.
The callee is an ordinary SIP phone behind the same proxy and understands none of
that. The gateway terminates the media on both sides and lets the media server
translate between them.

Four things make this scenario different from the two above:

- `media` is `{:mediaserver, …}`, with `webrtc: :yes` on the browser leg. From
  there the SDP bodies that cross are **ours** in both directions: the browser is
  answered by the media server, the phone is offered by the media server, and the
  two endpoints are attached when the phone answers;
- the phone leg carries a `profile:` instead of a fixed `webrtc:`. What the phone
  speaks is not known here — it is whatever the proxy pointed at — so the gateway
  offers WebRTC, then `RTP/AVPF`, then plain `RTP/AVP`, one INVITE per rung, and
  stops at the first the phone accepts. See [Offer profiles](#offer-profiles);
- the call is resolved before it is carried. `b2bua_resolve/1` gives every target
  its address, and `media_connect()` then asks for a media server that serves the
  interface the phone is on. A server chosen before the target is a server that
  may not reach it;
- the call now has a media plane, and two ways to be without one. There may be no
  media server at all: nothing is placed, the browser gets a `503`, and no handset
  rings. Or the server goes away under a call already up, which the `:ms_event`
  clauses handle.

The R-URI is kept and the request routed back to the proxy — the proxy decided
whom this call is for, and the gateway does not second-guess it.

```elixir
defmodule B2BUA.WebrtcGw do
  use SIP.Scenario

  uas(:invite)

  config(
    domains: :any,
    proxy: "sip:proxy.example.com:5060",
    # What the callee is offered, and what to offer it next if it refuses
    # (design §7.5): the ladder is `webrtc → avpf → avp`. `:avp` for a gateway
    # facing phones that are known never to do WebRTC — one offer, no ladder;
    # `:webrtc_required` for one that refuses to place the call in the clear.
    profile: :webrtc_if_supported,
    mediaserver: %{module: :mendooze, url: "http://10.0.0.12:9090"}
  )

  # The browser leg takes WebRTC. The phone leg says nothing about transport
  # here — the profile does, one rung at a time, and writing `webrtc:` in
  # `outbound:` as well would fix the very thing the ladder exists to discover.
  # Audio transcodes only if the two do not share a codec; video is forced
  # because a browser's VP8 and a phone's H.264 never meet.
  @media {:mediaserver,
          inbound: [webrtc: :yes, media: :audio_video],
          outbound: [media: :audio_video],
          transcode: [audio: :avoid, video: :force]}

  state initial_state do
    goto(wait_invite)
  end

  state wait_invite do
    on_events do
      {:INVITE, req, _trans, _dlg} ->
        b2bua_reply(req, 100, "Trying")

        peer = %SIP.B2bua.Peer{
          uris: [req.ruri],
          # keep what the proxy asked for; only route it back to the proxy
          ruri: :keep,
          outbound_proxy: ctx_get(:proxy),
          # A phone that answers "Not Acceptable Here" is refusing the BODY, not
          # the call: the framework offers it the next profile down, on a new
          # INVITE to the same target, before anything else is tried.
          profile: ctx_get(:profile)
        }

        # Where the call goes, before which media server carries it: the outbound
        # leg's media has to leave by an interface the callee can reach, and only
        # the resolved target says which that is.
        b2bua_resolve(peer)

        # Then the media server: without one there is nothing to answer the
        # browser with, and the outbound INVITE has no body to carry.
        media_connect()

        # Do not ring a phone for a call we cannot carry. Both legs terminate
        # their media here, so with no media server there is no offer to place
        # and nothing to answer the browser with — the same verdict record.exs
        # reads at the same spot, refused before the call goes anywhere.
        #
        # The refusal is SENT here rather than in the state it leads to: `goto`
        # aborts the scenario outright while `lasterr` is set, and `b2bua_reply`
        # is what puts it back to `:ok`. A reply deferred to the next state is a
        # reply the browser never gets.
        case ctx_get(:lasterr) do
          {:error, :no_media_server} = err ->
            b2bua_reply(req, 503, "Service Unavailable")
            goto(no_media_server, "no media server: #{inspect(err)}")

          _ ->
            b2bua_forward(req, b2bua_resolved_peer(), @media)

            cond do
              ctx_get(:lasterr) == :ok ->
                goto(proceeding, "INVITE relayed")

              # The media plane went away between the connection and the offer.
              b2bua_media_unavailable?() ->
                reason = ctx_get(:lasterr)
                b2bua_reply(req, 503, "Service Unavailable")
                goto(no_media_server, "media plane gone: #{inspect(reason)}")

              true ->
                # The offer could not be terminated (no common codec, a WebRTC
                # offer we were told not to take). That is a statement about what
                # the caller asked for, so it is a 488 — not a 500, which would
                # blame us.
                reason = ctx_get(:lasterr)
                b2bua_reply(req, 488, "Not Acceptable Here")
                scenario_failure("media setup failed: #{inspect(reason)}")
            end
        end
    after
      60_000 -> scenario_failure("no INVITE received")
    end
  end

  # No media plane to be had — the pool looked and found none, or the one it had
  # went away while the offer was being placed. Ours, not the browser's, which is
  # why the `503` above says so: it leaves the proxy in front free to try another
  # gateway, where a `488` would blame an offer that was fine.
  #
  # A state of its own rather than two more lines in each branch, for the reason
  # record.exs gives: both ways of losing the media plane end the same way, and
  # the end includes releasing what the browser leg may already have allocated —
  # `media_cleanup_ressources` is nil-safe, so the branch that never connected
  # anything passes through it unchanged.
  state no_media_server do
    media_cleanup_ressources()
    scenario_failure("no media server available")
  end

  state proceeding do
    on_events do
      # A provisional. Its SDP, if it has one, is dropped by the framework: with
      # a media server the phone's early media is a media event, not an answer
      # to relay — the browser's answer was decided when its INVITE arrived.
      {:outbound, {code, resp, _trans, _dlg}} when code in 101..199 ->
        b2bua_forward_reply(resp)
        stay("provisional #{code}")

      # The phone answered: the framework feeds its answer to the outbound
      # endpoint, attaches the two, and puts OUR answer in the 200 the browser
      # receives. One line, and it is the same line as in direct-call.exs.
      {:outbound, {200, resp, _trans, _dlg}} ->
        b2bua_forward_reply(resp)
        goto(wait_ack, "200 OK relayed")

      # A final from the phone — or a 2xx whose media could not be bridged,
      # which the framework hands over as a 488.
      #
      # `b2bua_hunting?/0` is what makes the offer ladder work from here: a 488
      # relayed while a profile is left is not the end of the call, it is the
      # framework having just re-offered the same phone something it may accept.
      # The same question covers a hunt over several targets, which is why it is
      # asked before anything is concluded.
      {:outbound, {code, resp, _trans, _dlg}} when code >= 300 ->
        b2bua_forward_reply(resp)

        if b2bua_hunting?() do
          stay("#{code}, still placing the call")
        else
          case b2bua_media_error() do
            nil -> scenario_success("callee answered #{code}")
            reason -> scenario_failure("call cannot be bridged: #{inspect(reason)}")
          end
        end

      # A CANCEL asks, it does not decide (RFC 3261 §16.7): wait for the phone's
      # final before releasing anything.
      {:CANCEL, req, _trans, _dlg} ->
        b2bua_cancel_forward()
        b2bua_forward(req)
        goto(cancelling, "caller cancelled")

      # The media plane went away while we were still ringing. There is no call
      # to hang up yet — the browser gets a 500 and the teardown CANCELs the
      # INVITE still ringing at the phone.
      {:ms_event, _ref, :server_disconnected} ->
        b2bua_reply(last_uas_req(), 500, "Media Server Unavailable")
        goto(releasing, "media server gone before answer")

      # The browser's leg is over without the browser having said so: its
      # transaction ended under us and the stack answered a final on our behalf.
      # Nobody is left to ring for, so stop the phone that still is.
      {:dialog_terminated, _dlg, reason} ->
        b2bua_cancel_forward()
        goto(releasing, "caller gone: #{inspect(reason)}")
    after
      180_000 ->
        b2bua_reply(last_uas_req(), 408, "Request Timeout")
        goto(releasing, "callee never answered")
    end
  end

  # The CANCEL has gone to the phone; its transaction is not over until a final
  # response says so (RFC 3261 §16.7). Ending here instead would leave a handset
  # that answers a fraction of a second later off-hook in a call nobody is in.
  #
  # `SIP.DialogImpl` catches that on its own — it is not a policy, so no script
  # may get it wrong — and this state does not make it correct, it makes it
  # VISIBLE. Every branch leaves through `releasing`, which frees the peer
  # connection the browser leg allocated.
  state cancelling do
    on_events do
      {:outbound, {487, _resp, _trans, _dlg}} ->
        goto(releasing, "caller cancelled, phone confirmed")

      # The race. Acknowledge the answer nobody is left to take, then end it
      # (§13.2.2.4 then §15) — and release the media on the way out.
      {:outbound, {200, _resp, _trans, _dlg}} ->
        b2bua_send_BYE()
        goto(releasing, "phone answered after the cancellation; hung up")

      {:outbound, {code, _resp, _trans, _dlg}} when code in 100..199 ->
        stay("provisional #{code} after cancel")

      {:outbound, {code, _resp, _trans, _dlg}} when code >= 300 ->
        goto(releasing, "caller cancelled, phone answered #{code}")

      {:outbound, {:dialog_terminated, _dlg, _reason}} ->
        goto(releasing, "caller cancelled, outbound leg gone")

      {:ms_event, _ref, :server_disconnected} ->
        goto(releasing, "media server gone while cancelling")

      {:dialog_terminated, _dlg, _reason} ->
        goto(releasing, "caller cancelled")
    after
      32_000 -> goto(releasing, "caller cancelled, phone never concluded")
    end
  end

  state wait_ack do
    on_events do
      {:ACK, req, _trans, _dlg} ->
        b2bua_forward(req)
        goto(connected, "ACK relayed")
    after
      32_000 ->
        b2bua_send_BYE()
        goto(releasing, "no ACK from the caller")
    end
  end

  state connected do
    on_events do
      {:BYE, req, _trans, _dlg} ->
        b2bua_forward(req)
        b2bua_reply(req, 200, "OK")
        goto(wait_far_bye_ok, "caller hung up")

      {:outbound, {:BYE, req, _trans, _dlg}} ->
        b2bua_forward(req)
        b2bua_reply(req, 200, "OK")
        goto(wait_far_bye_ok, "callee hung up")

      # A re-offer. On a WebRTC leg this is most often an ICE restart or a new
      # candidate address — the browser moved, our endpoint did not, and telling
      # the phone would be noise at best.
      {m, req, _trans, _dlg} when m in [:INVITE, :UPDATE] ->
        case b2bua_reoffer_kind(req) do
          kind when kind in [:address_change, :no_sdp, :no_change] ->
            b2bua_reply_reoffer(req)
            stay("#{m} answered locally (#{kind})")

          kind ->
            b2bua_forward(req)
            stay("relayed #{m} (#{kind})")
        end

      {:outbound, {m, req, _trans, _dlg}} when m in [:INVITE, :UPDATE] ->
        case b2bua_reoffer_kind(req) do
          kind when kind in [:address_change, :no_sdp, :no_change] ->
            b2bua_reply_reoffer(req)
            stay("#{m} answered locally (#{kind})")

          kind ->
            b2bua_forward(req)
            stay("relayed #{m} (#{kind})")
        end

      # One media went quiet. Worth saying, not worth hanging up for — a browser
      # that turned its camera off is still on the call.
      {:ms_event, _ref, {:media_timeout, media}} ->
        stay("#{media} went silent")

      # Every negotiated media is silent: there is nothing left to carry.
      {:ms_event, _ref, :media_lost} ->
        b2bua_send_BYE()
        b2bua_reply(last_uas_req(), 200, "OK")
        goto(releasing, "media stopped flowing")

      # The media server itself is gone. With one media session per call this
      # takes the CALL down, not one leg.
      {:ms_event, _ref, :server_disconnected} ->
        b2bua_send_BYE()
        b2bua_reply(last_uas_req(), 200, "OK")
        goto(releasing, "media server disconnected")

      {:dialog_terminated, _dlg, reason} ->
        goto(releasing, "inbound leg ended: #{inspect(reason)}")

      {:outbound, {:dialog_terminated, _dlg, reason}} ->
        goto(releasing, "outbound leg ended: #{inspect(reason)}")

      {:ACK, req, _trans, _dlg} ->
        b2bua_forward(req)
        stay("ACK relayed (caller -> callee)")

      {:outbound, {:ACK, req, _trans, _dlg}} ->
        b2bua_forward(req)
        stay("ACK relayed (callee -> caller)")

      {:outbound, {m, req, _trans, _dlg}} when is_atom(m) ->
        b2bua_forward(req)
        stay("relayed #{m} (callee -> caller)")

      {:outbound, {code, resp, _trans, _dlg}} when is_integer(code) ->
        b2bua_forward_reply(resp)
        stay("relayed #{code} (callee -> caller)")

      {m, req, _trans, _dlg} when is_atom(m) ->
        b2bua_forward(req)
        stay("relayed #{m} (caller -> callee)")

      {code, resp, _trans, _dlg} when is_integer(code) ->
        b2bua_forward_reply(resp)
        stay("relayed #{code} (caller -> callee)")
    after
      14_400_000 -> goto(releasing, "maximum call duration reached")
    end
  end

  state wait_far_bye_ok do
    on_events do
      {:outbound, {200, _resp, _trans, _dlg}} -> goto(releasing, "call relayed and ended")
      {200, _resp, _trans, _dlg} -> goto(releasing, "call relayed and ended")
      {:dialog_terminated, _dlg, _reason} -> goto(releasing, "call ended")
      {:outbound, {:dialog_terminated, _dlg, _reason}} -> goto(releasing, "call ended")
    after
      5_000 -> goto(releasing, "BYE unanswered, closing anyway")
    end
  end

  # Every exit path comes through here.
  state releasing do
    media_cleanup_ressources()
    scenario_success("call released")
  end

  on_shutdown do
    media_cleanup_ressources()
    scenario_aborted("controller asked to stop")
  end
end
```

What is worth noticing:

- **The scenario never touches an SDP body** and never calls a bridge primitive.
  `b2bua_forward_reply/1` builds the bridge when it relays the `200`, the one
  moment both sides are known.
- **`webrtc: :yes` / `webrtc: :no` is the gateway.** Everything else — DTLS
  fingerprints, ICE candidates, `RTP/SAVPF` versus `RTP/AVP`, rtcp-mux — follows
  from those two words.
- **`transcode: [video: :force]`** because a browser and a SIP phone rarely share
  a video codec: each side is served the codec it asked for, and the cost is
  explicit at read time instead of at call time. Worth knowing what it gives up —
  when the two *do* share one (a browser and a phone that both do H.264),
  `:avoid` would have relayed it and `:force` converts anyway. Choose `:force`
  when you want a known codec on each leg, `:avoid` when you want the cheapest
  path the peers allow.
- **`ruri: :keep` + `outbound_proxy`** are two orthogonal questions: *what* the
  forwarded request asks for, and *where* it is sent. A gateway sitting beside a
  proxy answers them differently — keep the target, change the hop.
- **The re-offer clauses are the only place the media mode changes what crosses.**
  In `direct-call.exs` a re-INVITE simply relays; here reading it first is what
  keeps a browser's ICE restart from waking the phone up.
- **Two exits release the media, not one.** `releasing` ends every call that got
  a media plane; `no_media_server` ends the ones that never got one, or lost it
  while the call was being placed. Both use `media_cleanup_ressources()` and not
  `media_stop()`, because the server may already be gone — and because it is
  nil-safe, so the path that connected nothing goes through it unchanged.
- **The `503` is sent before the `goto`, not in the state it leads to.** `goto`
  aborts the scenario outright while `lasterr` is set, and the reply is what puts
  it back to `:ok`. A refusal written inside `no_media_server` is a refusal the
  browser never receives.
