# Reference ACD script, waiting-media form (lot A8 of docs/design/acd-plan.md,
# design docs/design/DESIGN-ACD.md §8): the ringback form is acd.exs — this one
# answers 183 with the media server's SDP, plays a prompt in a loop while the
# queue hunts, and bridges when an agent answers. The hunt is the queue's, as
# in acd.exs: `Kelix.Mod.Queue.peer/2` hands back the peer whose hunt the queue
# drives, and this script only walks it.
#
# Wiring (domains.toml), one block for the whole ACD:
#
#     [[domain]]
#     name = "acd.example.com"
#
#       [[domain.call]]
#       default = true
#       script  = "acd-media.exs"
#
#       [[domain.presence]]
#       event-package = "presence"
#       subscribe     = "subscribe-agent.exs"
#
# The queue is the Request-URI's user part on this (ACD) domain:
# `support@acd.example.com` is the queue `support`. The agents log in with
# `subscribe-agent.exs` (or `register-agent.exs` in autologin mode), not with
# this script.
#
# One instance is spawned per inbound INVITE by Kelix.Router → Kelix.InstancePool.
# The served domain is injected into the context (sip_ctx.domain) by the router.

defmodule Kelix.ACDMedia do
  use SIP.Scenario
  use SIP.Session.CallUAS
  use SBB.Call

  uas(:invite)

  # Declared so the load-time contract (§5.3) refuses this script when the queue
  # module is missing, instead of failing on the first INVITE.
  config(uses_modules: [:queue], prompt: "/var/lib/kelixip/rec/queue-prompt.wav")

  # Both legs terminate on the media server: the inbound endpoint is created by
  # the 183 below, and the forward reuses it — the SDP bodies that cross are
  # ours in both directions.
  @media {:mediaserver,
          inbound: [webrtc: :if_offered, media: :audio_video],
          outbound: [webrtc: :no, media: :audio_video],
          transcode: [audio: :avoid, video: :avoid]}

  # The bound on one agent's ring when the queue named none (it always does —
  # `ring_timeout` on the queue — this is only the backstop).
  @default_ring_timeout 20_000

  # A provisional response at least this often while the caller waits — under
  # three minutes, so no timer upstream expires first. The 183 already told the
  # caller the call is progressing; these 180s keep the INVITE alive.
  @keepalive_ms 60_000

  # Lot A10: the 182 Queued announcement, at entry then every `announce` seconds
  # while the call is parked. The document is the annex of
  # docs/kelixip/modules/queue.md; the reason phrase carries the same figures
  # in plain text. A macro, not a defp: the verbs read var!(sip_ctx) — and a
  # macro must be defined before the states that use it.
  defmacrop announce_if_due() do
    quote do
      _ = var!(sip_ctx)
      now = System.monotonic_time(:millisecond)

      case Kelix.Mod.Queue.announcement(%{domain: ctx_get(:domain)}, appdata_get(:queue_slug), last_uas_req().callid) do
        {:ok, %{announce: period, position: pos, waiting: nw, wait: wt, estimate: est}}
        when period > 0 ->
          # nil = never announced: the first parked poll sends the 182 at
          # entry. Differences only — monotonic_time is not guaranteed positive.
          last = appdata_get(:last_announce_at)

          if is_nil(last) or now - last >= period * 1000 do
            domain = ctx_get(:domain)
            slug = appdata_get(:queue_slug)

            xml =
              "<?xml version=\"1.0\" encoding=\"UTF-8\"?>" <>
                "<queue xmlns=\"urn:ives:kelixip:queue:announcement\" domain=\"#{domain}\" slug=\"#{slug}\">" <>
                "<position>#{pos}</position><waiting>#{nw}</waiting>" <>
                "<wait>#{wt}</wait><estimate>#{est}</estimate></queue>"

            reply_invite_with_body(182, %{contenttype: "application/queue+xml", data: xml},
              reason: "Queued: position #{pos} of #{nw}, waited #{wt}s, about #{div(est, 60)}min"
            )

            appdata_set(:last_announce_at, now)
          end

        _ ->
          :ok
      end
    end
  end

  state initial_state do
    goto(wait_invite)
  end

  # The {:INVITE, …} that created this instance is already in our mailbox.
  state wait_invite do
    on_events do
      {:INVITE, req, _trans, _dlg} ->
        b2bua_reply(req, 100, "Trying")
        media_connect()

        case ctx_get(:lasterr) do
          :ok ->
            # Answer the caller ourselves, with media: 183 with OUR SDP, and
            # the prompt in a loop on the inbound leg while the queue hunts.
            reply_invite_with_sdp(183, webrtc: :if_offered)
            appdata_set(:last_keepalive_at, System.monotonic_time(:millisecond))
            media_play(ctx_get(:prompt), leg: :inbound, loop: true)

            slug = queue_slug(req)

            case Kelix.Mod.Queue.peer(sip_ctx, slug) do
              {:ok, peer} ->
                appdata_set(:queue_slug, slug)
                b2bua_forward(req, peer, @media)

                if ctx_get(:lasterr) == :ok do
                  goto(hunting, "queued on #{slug}, prompt playing")
                else
                  b2bua_reply(req, 500, "Server Internal Error")
                  goto(releasing, "cannot place the call: #{inspect(ctx_get(:lasterr))}")
                end

              {:error, :unknown_queue} ->
                b2bua_reply(req, 404, "Not Found")
                goto(releasing, "no queue named #{inspect(slug)} on this domain")

              # declared, but nobody logged in and join_empty is false
              {:error, :empty} ->
                b2bua_reply(req, 480, "Temporarily Unavailable")
                goto(releasing, "no agent logged in")

              {:error, reason} ->
                b2bua_reply(req, 503, "Service Unavailable")
                goto(releasing, "queue module unavailable: #{inspect(reason)}")
            end

          err ->
            # No media plane: there is nothing to answer the caller with, and
            # nothing to play. 503, so an upstream proxy may try elsewhere.
            b2bua_reply(req, 503, "Service Unavailable")
            scenario_failure("no media server: #{inspect(err)}")
        end

      {:dialog_terminated, _dlg, _reason} ->
        scenario_aborted("caller vanished before the INVITE")
    after
      60_000 -> scenario_failure("no INVITE received")
    end
  end

  # The hunt the queue drives, while the prompt plays. Same shape as acd.exs:
  # parked on {:serial_waiting, ms}, ringing on {:serial_attempting, …}, and
  # the `after` re-armed on the wait or the ring timeout.
  state hunting do
    on_events do
      # Nobody available: park, announce the wait as a 182 Queued (lot A10,
      # `announce` on the queue — at entry, then every `announce` seconds), keep
      # the INVITE alive with a 180 at least every @keepalive_ms, and ask again
      # when the queue says.
      {:outbound, {:serial_waiting, ms, _at}} ->
        appdata_set(:wait_ms, ms)
        announce_if_due()

        now = System.monotonic_time(:millisecond)

        if now - (appdata_get(:last_keepalive_at) || 0) >= @keepalive_ms do
          b2bua_reply(last_uas_req(), 180, "Ringing")
          appdata_set(:last_keepalive_at, now)
        end

        goto(loop, "parked, asking again in #{ms} ms")

      # An agent is ringing: re-arm the after on the ring timeout it was offered
      # with — hence `goto loop` and not `stay`, which would keep the previous
      # deadline.
      {:outbound, {:serial_attempting, uri, _at}} ->
        appdata_set(:wait_ms, nil)
        goto(loop, "ringing #{uri}")

      {:outbound, {:serial_not_reachable, uri, code, _at}} ->
        stay("#{uri} did not take it (#{inspect(code)})")

      # max_wait over, or no member logged in and join_empty false: the queue is
      # done with this call — what the caller gets is this script's decision.
      {:outbound, {:serial_exhausted, _at}} ->
        b2bua_reply_on(:caller, last_uas_req(), 480, "Temporarily Unavailable")
        goto(releasing, "queue exhausted: no agent took the call")

      # 18x from an agent: relayed — but with a media server the callee's SDP is
      # dropped by the framework, our 183 already answered the caller.
      {:outbound, {code, resp, _trans, _dlg}} when code in 101..199 ->
        b2bua_forward_reply(resp)
        stay("provisional #{code}")

      # An agent took the call: stop the prompt FIRST, then bridge — the
      # framework attaches the two endpoints as it relays this 200.
      {:outbound, {200, resp, _trans, _dlg}} ->
        media_stop(kind: :player, leg: :inbound)
        b2bua_forward_reply(resp)
        goto(wait_ack, "an agent took the call")

      # A 487 answers the CANCEL b2bua_try_next/0 sent the ringing branch, and
      # the framework never hunts on a 487 (@never_retry): forward_reply would
      # relay it to the caller and end his INVITE. While the hunt is still on it
      # is not the call's answer — the final comes from :serial_exhausted or an
      # agent's 200.
      {:outbound, {487, resp, _trans, _dlg}} ->
        if b2bua_hunting?() do
          stay("487 from the branch we cancelled; the hunt goes on")
        else
          b2bua_forward_reply(resp)
          goto(releasing, "no agent took the call (487)")
        end

      {:outbound, {code, resp, _trans, _dlg}} when code >= 300 ->
        b2bua_forward_reply(resp)

        if b2bua_hunting?() do
          stay("#{code}, the queue tries another agent")
        else
          goto(releasing, "no agent took the call (#{code})")
        end

      # A CANCEL asks, it does not decide (RFC 3261 §16.7): stop the prompt,
      # stop the search, and tell the agent still being rung — but while parked
      # there is no outbound leg to relay the CANCEL to.
      {:CANCEL, req, _trans, _dlg} ->
        media_stop(kind: :player, leg: :inbound)

        if b2bua_outbound_leg() do
          b2bua_cancel_forward()
          b2bua_forward(req)
          goto(cancelling, "caller cancelled")
        else
          b2bua_cancel_forward()
          goto(releasing, "caller cancelled while parked")
        end

      {:BYE, req, _trans, _dlg} ->
        media_stop(kind: :player, leg: :inbound)
        b2bua_cancel_forward()
        b2bua_reply(req, 200, "OK")
        goto(releasing, "caller hung up while waiting in the queue")

      # The caller's leg is over without the caller having said so. Nobody is
      # left to hunt for, so stop the agent still being rung.
      {:dialog_terminated, _dlg, reason} ->
        media_stop(kind: :player, leg: :inbound)
        b2bua_cancel_forward()
        goto(releasing, "caller gone: #{inspect(reason)}")

      {:ms_event, _server, :server_disconnected} ->
        b2bua_reply(last_uas_req(), 500, "Media Server Unavailable")
        goto(releasing, "media server gone while waiting")
    after
      # Parked: the poll period the queue asked for. Ringing: the ring timeout
      # it named for this attempt. Either way, when it expires the hunt is asked
      # for the next target.
      (appdata_get(:wait_ms) || b2bua_ring_timeout() || @default_ring_timeout) ->
        b2bua_try_next()
        goto(loop, "asking the queue for a target")
    end
  end

  # From here on, nothing is specific to a queue: these are the states every
  # B2BUA scenario shares.

  state cancelling do
    on_events do
      {:outbound, {487, _resp, _trans, _dlg}} ->
        goto(releasing, "caller abandoned, agent confirmed")

      {:outbound, {200, _resp, _trans, _dlg}} ->
        b2bua_send_BYE()
        goto(releasing, "agent answered after the caller abandoned; hung up")

      {:outbound, {code, _resp, _trans, _dlg}} when code in 100..199 ->
        stay("provisional #{code} after cancel")

      {:outbound, {code, _resp, _trans, _dlg}} when code >= 300 ->
        goto(releasing, "caller abandoned, agent answered #{code}")

      {:outbound, {:dialog_terminated, _dlg, _reason}} ->
        goto(releasing, "caller abandoned, agent leg gone")

      {:dialog_terminated, _dlg, _reason} ->
        goto(releasing, "caller abandoned")
    after
      32_000 -> goto(releasing, "caller abandoned, agent never concluded")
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

  # The call is up: the prompt is already stopped, `bridge/1` is the relay, as
  # in direct-call.exs.
  state connected do
    bridge()

    on_events do
      {:bridge, :caller_hung_up, _} ->
        goto(releasing, "call relayed and ended: caller hung up")

      {:bridge, :callee_hung_up, _} ->
        goto(releasing, "call relayed and ended: agent hung up")

      {:bridge, :session_expired, %{leg: leg}} ->
        goto(releasing, "session timer expired on the #{leg}'s leg")

      {:bridge, :max_duration, _} ->
        goto(releasing, "maximum call duration reached")

      {:bridge, :media_lost, %{reason: reason}} ->
        goto(releasing, "media plane gone from a live call: #{reason}")

      {:bridge, :interrupted, %{message: message}} ->
        goto(releasing, "bridge interrupted: #{inspect(message)}")

      {:ms_event, _server, :server_disconnected} ->
        b2bua_send_BYE()
        b2bua_reply(last_uas_req(), 200, "OK")
        goto(releasing, "media server disconnected")
    end
  end

  # Every exit path comes through here: the prompt if it is still running, the
  # reservation (via the framework's teardown), and both peer connections.
  state releasing do
    media_stop(kind: :player, leg: :inbound)
    media_cleanup_ressources()
    scenario_success("call released")
  end

  on_shutdown do
    media_stop(kind: :player, leg: :inbound)
    media_cleanup_ressources()
    scenario_aborted("B2BUA stopped gracefully")
  end

  # ── helpers ──────────────────────────────────────────────────────────────────

  # The queue this INVITE is for: the Request-URI's user part on this (ACD)
  # domain — `support@acd.example.com` is the queue `support`.
  defp queue_slug(req) do
    case Map.get(req, :ruri) do
      %SIP.Uri{userpart: slug} when is_binary(slug) and slug != "" -> slug
      _no_user -> nil
    end
  end
end
