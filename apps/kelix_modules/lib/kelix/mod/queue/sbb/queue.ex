defmodule Kelix.Mod.Queue.SBB.Queue do
  @moduledoc """
  The FSM behind `Kelix.Mod.Queue.SBB.queue/1`: the states of `acd.exs` from the
  forward to the agent's answer, once — `initial_state` (the queue lookup and
  the media plane), `forwarding` (the forward itself), `hunting` (the hunt the
  queue drives), `cancelling` and `wait_ack`. The reference script's `connected`
  state stays with the script: what the call is once an agent took it is the
  call flow's business, not the queue's.

  The queue is the Request-URI's user part on the served (ACD) domain, unless
  `:slug` says otherwise. The outcomes that end the call are answered here —
  404 unknown queue, 480 nobody logged in and `join_empty` false or `max_wait`
  over, 503 module down or no media plane, 500 forward failed — so a script
  never has to remember them; what is returned is the verdict for the script to
  log or bill.

  ## Media relay (the `:media` and `:profile` options)

  With `media: {:mediaserver, …}` the call relays its media through a media
  server, both legs terminating there. The block connects the plane itself when
  the host has not (and then owns it until the call comes up — see `cleanup/1`);
  a host that connected one keeps it. With `profile: :webrtc_if_supported` on
  top, every attempt walks the offer ladder of `webrtc-gw.exs` — WebRTC presumed
  on the agent, a 488 walking down to plain SIP — and each attempt is clamped by
  the rung member's own `webrtc` flag: a member declared `webrtc: false` is
  offered plain SIP/RTP straight away (`SIP.B2bua.Profile.attempt_ladder/2`).

  ## What it returns (namespace `:queue`)

    * `{:queue, :connected, %{}}` — an agent answered 200 and the caller's
      ACK crossed;
    * `{:queue, :exhausted, %{}}` — the hunt is over (`max_wait`, or no agent
      logged in with `join_empty` false); the caller got a 480;
    * `{:queue, :unknown_queue, %{slug: slug}}` — no such queue on this domain;
      the caller got a 404;
    * `{:queue, :empty, %{slug: slug}}` — the queue exists but nobody is logged
      in and `join_empty` is false; the caller got a 480;
    * `{:queue, :unavailable, %{reason: reason}}` — the queue module is down,
      or the media plane this call relays through could not be connected; the
      caller got a 503;
    * `{:queue, :caller_left, data}` — the caller left while waiting; `data`
      distinguishes the cause:
      * `%{cause: :cancelled, code: code}` — the caller sent CANCEL; the target
        being rung was told (when there was one), and `code` is the final the
        attempt ended on;
      * `%{cause: :hung_up}` — the caller sent BYE while waiting;
      * `%{cause: :gone, reason: reason}` — the caller's dialog ended while
        waiting, without CANCEL or BYE;
    * `{:queue, :failed, %{reason: reason, cause: cause}}` — the forward could
      not be placed; the caller got a 503 (no media plane), a 488 (the offer
      could not be terminated) or a 500.
  """

  use SIP.SBB

  @sbb_namespace :queue

  @sbb_args [:slug, :media, :profile]

  @sbb_returns [
    connected: "an agent answered 200 and the caller's ACK crossed — %{}",
    exhausted:
      "the hunt is over (max_wait, or no agent logged in and join_empty false); " <>
        "the caller got a 480 — %{}",
    unknown_queue: "no queue of that slug on this domain; the caller got a 404 — %{slug}",
    empty: "the queue exists but nobody is logged in and join_empty is false; 480 sent — %{slug}",
    unavailable:
      "the queue module did not answer, or the media plane this call relays through " <>
        "could not be connected; the caller got a 503 — %{reason}",
    caller_left:
      "the caller left while waiting — %{cause: :cancelled, code: code} after a CANCEL " <>
        "(code is the final the attempt ended on), %{cause: :hung_up} after a BYE, " <>
        "or %{cause: :gone, reason: reason} when the dialog ended without either",
    failed:
      "the forward could not be placed — %{reason, cause}: `:forward_failed`, " <>
        "`:media_unavailable` (no media plane, the caller got a 503), `:media_setup` " <>
        "(the caller's offer could not be terminated, 488), `:profile_needs_media_server` " <>
        "or `:unknown_offer_profile` (the `:profile` option is unusable, 500)"
  ]

  # A backstop, not the protocol timer: the queue's own poll and ring timeout are
  # what actually bound the hunt; this one only catches a sequence that somehow
  # reaches neither.
  @sbb_timeout 300_000

  # The bound on one agent's ring when the queue named none (it always does —
  # `ring_timeout` on the queue — this is only the backstop).
  @default_ring_timeout 20_000

  # The queue lookup, and the media plane when this call relays media. No
  # on_events: it decides and moves on.
  state initial_state do
    req = last_uas_req()
    slug = sbb_data_get(:slug) || queue_slug(req)
    media = sbb_data_get(:media) || false
    profile = sbb_data_get(:profile)

    # An offer profile means GENERATING an offer, which only a media server
    # does (§7.5): refused here, where the option was written, rather than
    # failing later inside the framework.
    cond do
      profile != nil and media == false ->
        b2bua_reply(req, 500, "Server Internal Error")

        sbb_return(
          {:queue, :failed, %{reason: :profile_needs_media_server, cause: profile}}
        )

      profile != nil and not SIP.B2bua.Profile.valid?(profile) ->
        b2bua_reply(req, 500, "Server Internal Error")
        sbb_return({:queue, :failed, %{reason: :unknown_offer_profile, cause: profile}})

      true ->
        case Kelix.Mod.Queue.peer(sip_ctx, slug, profile: profile) do
          {:ok, peer} ->
            appdata_set(:queue_peer, peer)
            appdata_set(:queue_slug, slug)
            appdata_set(:queue_media, media)

            # The media plane, when this call relays media: connected here when
            # the host has not connected one already (the acd-media.exs
            # pattern), so the option alone is enough — and a host that picked
            # a server explicitly keeps it. Both ways out leave from INSIDE
            # their branch: a context rebound in an `if` does not survive it,
            # and `goto` carries the context it is written with. When the block
            # connected, it OWNS the plane and releases it on every exit that
            # does not hand a live call over (cleanup/1 below).
            if match?({:mediaserver, _}, media) and not is_pid(sip_ctx.mediaserverpid) do
              media_connect()

              case ctx_get(:lasterr) do
                # No media server to relay through: ours, not the caller's
                # offer — a 503 lets an upstream proxy try another route,
                # where a 488 would blame an offer that was fine
                # (webrtc-gw.exs reads it the same way).
                {:error, :no_media_server} ->
                  b2bua_reply(req, 503, "Service Unavailable")
                  sbb_return({:queue, :unavailable, %{reason: :no_media_server}})

                _ ->
                  appdata_set(:queue_media_owner, true)
                  goto(forwarding, "queued on #{slug}, media plane connected")
              end
            else
              goto(forwarding, "queued on #{slug}")
            end

          {:error, :unknown_queue} ->
            b2bua_reply(req, 404, "Not Found")
            sbb_return({:queue, :unknown_queue, %{slug: slug}})

          # declared, but nobody logged in and join_empty is false
          {:error, :empty} ->
            b2bua_reply(req, 480, "Temporarily Unavailable")
            sbb_return({:queue, :empty, %{slug: slug}})

          {:error, reason} ->
            b2bua_reply(req, 503, "Service Unavailable")
            sbb_return({:queue, :unavailable, %{reason: reason}})
        end
    end
  end

  # The forward itself, once the peer and the media plane are settled. A state
  # of its own because the connect above is conditional: both ways out of
  # initial_state `goto` here from inside their branch, carrying the context
  # they built.
  state forwarding do
    req = last_uas_req()
    peer = appdata_get(:queue_peer)
    media = appdata_get(:queue_media)
    slug = appdata_get(:queue_slug)

    b2bua_forward(req, peer, media)

    cond do
      ctx_get(:lasterr) == :ok ->
        goto(hunting, "forwarded on #{slug}")

      # The media plane went away between the connection and the offer: ours,
      # so a 503.
      b2bua_media_unavailable?() ->
        b2bua_reply(req, 503, "Service Unavailable")

        sbb_return(
          {:queue, :failed, %{reason: :media_unavailable, cause: ctx_get(:lasterr)}}
        )

      # The offer could not be terminated (no common codec, a WebRTC offer we
      # were told not to take): a statement about what the caller asked for,
      # so a 488 — not a 500, which would blame us.
      media != false ->
        b2bua_reply(req, 488, "Not Acceptable Here")
        sbb_return({:queue, :failed, %{reason: :media_setup, cause: ctx_get(:lasterr)}})

      true ->
        b2bua_reply(req, 500, "Server Internal Error")
        sbb_return({:queue, :failed, %{reason: :forward_failed, cause: ctx_get(:lasterr)}})
    end
  end

  # The hunt the queue drives. What is specific to a queue is the waiting: the
  # provider answers `{:wait, ms}` while nobody is available — the caller is
  # parked, nothing is dialled — and the block asks again after `ms`. While an
  # agent rings, the `after` is the ring timeout the queue named for this
  # attempt (`b2bua_ring_timeout/0`), and when it expires the hunt is asked
  # for the next target (`b2bua_try_next/0`).
  state hunting do
    on_events do
      # Nobody available: park, and ask again when the queue says.
      {:outbound, {:serial_waiting, ms, _at}} ->
        appdata_set(:wait_ms, ms)
        goto(loop, "parked, asking again in #{ms} ms")

      # An agent is ringing: re-arm the after on the ring timeout it was
      # offered with — hence `goto loop` and not `stay`, which would keep the
      # previous deadline.
      {:outbound, {:serial_attempting, uri, _at}} ->
        appdata_set(:wait_ms, nil)
        goto(loop, "ringing #{uri}")

      {:outbound, {:serial_not_reachable, uri, code, _at}} ->
        stay("#{uri} did not take it (#{inspect(code)})")

      # The offer ladder walking down on the agent being rung (§7.5): the
      # framework re-offers the SAME target one profile down after a 488 —
      # WebRTC presumed, plain SIP fallen back to. Progress, not an outcome:
      # the hunt goes on, and the caller hears none of it.
      {:outbound, {:profile_fallback, uri, profile, _at}} ->
        stay("#{uri} refused the offer, re-offered #{inspect(profile)}")

      # max_wait over, or no member logged in and join_empty false: the queue
      # is done with this call. `b2bua_reply_on(:caller, …)` because this
      # event's leg is the outbound one — which does not even exist while the
      # hunt is parked — and the answer is the caller's.
      {:outbound, {:serial_exhausted, _at}} ->
        b2bua_reply_on(:caller, last_uas_req(), 480, "Temporarily Unavailable")
        sbb_return({:queue, :exhausted, %{}})

      # 18x from an agent: relayed — the caller already heard the host's
      # provisionals, and relaying a 183 with SDP would pin the call to an agent
      # the hunt has not chosen.
      {:outbound, {code, resp, _trans, _dlg}} when code in 101..199 ->
        b2bua_forward_reply(resp)
        stay("provisional #{code}")

      {:outbound, {200, resp, _trans, _dlg}} ->
        b2bua_forward_reply(resp)
        goto(wait_ack, "an agent took the call")

      # A 487 answers the CANCEL b2bua_try_next/0 sent the ringing branch, and
      # the framework never hunts on a 487 (@never_retry): forward_reply would
      # relay it to the caller and end his INVITE. While the hunt is still on
      # (parked for retry, or another agent ringing) it is NOT the call's
      # answer — the final comes from :serial_exhausted or an agent's 200.
      {:outbound, {487, resp, _trans, _dlg}} ->
        if b2bua_hunting?() do
          stay("487 from the branch we cancelled; the hunt goes on")
        else
          b2bua_forward_reply(resp)
          b2bua_reply_on(:caller, last_uas_req(), 480, "Temporarily Unavailable")
          sbb_return({:queue, :exhausted, %{code: 487}})
        end

      {:outbound, {code, resp, _trans, _dlg}} when code >= 300 ->
        b2bua_forward_reply(resp)

        if b2bua_hunting?() do
          stay("#{code}, the queue tries another agent")
        else
          # The hunt is over: this final IS the answer of the call.
          b2bua_reply_on(:caller, last_uas_req(), 480, "Temporarily Unavailable")
          sbb_return({:queue, :exhausted, %{code: code}})
        end

      # A CANCEL asks, it does not decide (RFC 3261 §16.7): stop the search AND
      # tell the agent still being rung — but while parked on {:wait, ms} there
      # is no outbound leg to relay the CANCEL to.
      {:CANCEL, req, _trans, _dlg} ->
        b2bua_cancel_forward()

        if b2bua_outbound_leg() do
          b2bua_forward(req)
          goto(cancelling, "caller cancelled")
        else
          sbb_return({:queue, :caller_left, %{cause: :cancelled, code: nil}})
        end

      {:BYE, req, _trans, _dlg} ->
        b2bua_cancel_forward()
        b2bua_reply(req, 200, "OK")
        sbb_return({:queue, :caller_left, %{cause: :hung_up}})

      # The caller's leg is over without the caller having said so. Nobody is
      # left to hunt for, so stop the agent still being rung.
      {:dialog_terminated, _dlg, reason} ->
        b2bua_cancel_forward()
        sbb_return({:queue, :caller_left, %{cause: :gone, reason: reason}})

      # The media plane went away while the queue hunts. There is no call to
      # hang up yet — the caller gets a 500 and the hunt stops, as
      # webrtc-gw.exs reads it in its proceeding state.
      {:ms_event, _ref, :server_disconnected} ->
        b2bua_cancel_forward()
        b2bua_reply_on(:caller, last_uas_req(), 500, "Media Server Unavailable")

        sbb_return(
          {:queue, :failed, %{reason: :media_unavailable, cause: :server_disconnected}}
        )
    after
      # Parked: the poll period the queue asked for. Ringing: the ring timeout
      # it named for this attempt. Either way, when it expires the hunt is
      # asked for the next target.
      (appdata_get(:wait_ms) || b2bua_ring_timeout() || @default_ring_timeout) ->
        b2bua_try_next()
        goto(loop, "asking the queue for a target")
    end
  end

  state cancelling do
    on_events do
      {:outbound, {487, _resp, _trans, _dlg}} ->
        sbb_return({:queue, :caller_left, %{cause: :cancelled, code: 487}})

      {:outbound, {200, _resp, _trans, _dlg}} ->
        b2bua_send_BYE()
        sbb_return({:queue, :caller_left, %{cause: :cancelled, code: 200}})

      {:outbound, {code, _resp, _trans, _dlg}} when code in 100..199 ->
        stay("provisional #{code} after cancel")

      {:outbound, {code, _resp, _trans, _dlg}} when code >= 300 ->
        sbb_return({:queue, :caller_left, %{cause: :cancelled, code: code}})

      {:outbound, {:dialog_terminated, _dlg, _reason}} ->
        sbb_return({:queue, :caller_left, %{cause: :cancelled, code: nil}})

      {:dialog_terminated, _dlg, _reason} ->
        sbb_return({:queue, :caller_left, %{cause: :cancelled, code: nil}})

      # The media plane went away while cancelling: the cancellation stands,
      # there is nothing left to release but what cleanup/1 releases.
      {:ms_event, _ref, :server_disconnected} ->
        sbb_return({:queue, :caller_left, %{cause: :cancelled, code: nil}})
    after
      32_000 -> sbb_return({:queue, :caller_left, %{cause: :cancelled, code: nil}})
    end
  end

  state wait_ack do
    on_events do
      {:ACK, req, _trans, _dlg} ->
        b2bua_forward(req)

        # The call is up: the media plane changes owner — the host's connected
        # state bridges and releases it, and cleanup/1 below must not tear it
        # down under a live call.
        appdata_set(:queue_call_up, true)
        sbb_return({:queue, :connected, %{}})
    after
      32_000 ->
        b2bua_send_BYE()
        sbb_return({:queue, :failed, %{reason: :no_ack, cause: :timeout}})
    end
  end

  @doc """
  What the block releases on every way out (FSL.Block's `cleanup/1`): the media
  plane it connected itself, on every exit that does not hand a live call to
  the host.

  Two ownership rules keep this from stepping on the host:

    * the host connected the plane itself (the acd-media.exs pattern): it stays
      the host's to release, exactly as before this block knew media;
    * the call came up (`:connected`): the plane changes owner — the host's
      connected state bridges and releases it, and tearing it down here would
      kill a live call.

  Every other exit — a queue miss, an exhausted hunt, a cancelled call, a
  failed forward after the block connected — releases what the block
  connected, so no branch can forget.
  """
  def cleanup(ctx) do
    cond do
      SIP.Context.appdata_get(ctx, :queue_call_up) ->
        ctx

      not SIP.Context.appdata_get(ctx, :queue_media_owner) ->
        ctx

      true ->
        SIP.Session.Media.media_cleanup_ressources(ctx)
    end
  end

  # ── helpers ──────────────────────────────────────────────────────────────────

  # The queue this INVITE is for: the Request-URI's user part on the served
  # (ACD) domain — `support@acd.example.com` is the queue `support`.
  defp queue_slug(req) do
    case Map.get(req, :ruri) do
      %SIP.Uri{userpart: slug} when is_binary(slug) and slug != "" -> slug
      _no_user -> nil
    end
  end
end
