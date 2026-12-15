# Fixture for b2bua_waiting_media_test.exs — acd-plan.md lot A8, §2 item 4:
# forwarding a call that already has its own media. The inbound leg is answered
# 183 with the media server's SDP, a prompt plays on it in a loop, and the
# forward to a TargetProvider reuses that same media connection; when the named
# target answers 200, the prompt is stopped and the two endpoints are bridged.
#
# The provider and the test process come in through the config: `provider:` is
# `{module, pid}` of a SIP.B2bua.TargetProvider, `test_pid:` receives the media
# server events verbatim so the test can watch the player.
defmodule B2BUA.WaitingPrompt do
  use SIP.Scenario
  use SIP.Session.CallUAS
  use SBB.Call

  uas(:invite)

  config(
    domains: :any,
    prompt: "/var/lib/kelixip/rec/prompt.wav",
    provider: nil,
    test_pid: nil
  )

  # Both legs terminate on the media server; the inbound endpoint was already
  # negotiated by the 183 below, so the forward reuses it.
  @media {:mediaserver,
          inbound: [webrtc: :if_offered, media: :audio_video],
          outbound: [webrtc: :no, media: :audio_video],
          transcode: [audio: :avoid, video: :avoid]}

  @default_ring_timeout 20_000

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
            # Answer the caller ourselves, with media: a 183 carrying OUR SDP,
            # not the callee's — the hunt is still free to move on afterwards.
            reply_invite_with_sdp(183, webrtc: :if_offered)

            # A provisional with a non-SDP body on the same INVITE (lot A10):
            # the 182 announcement. No SDP is repeated.
            reply_invite_with_body(182, %{contenttype: "application/queue+xml", data: "<queue><position>1</position></queue>"},
              reason: "Queued: position 1"
            )
            # The waiting prompt, in a loop, on the inbound leg only.
            media_play(ctx_get(:prompt), leg: :inbound, loop: true)

            {mod, pid} = ctx_get(:provider)

            peer = %SIP.B2bua.Peer{
              provider: {mod, pid},
              fork: :serial,
              notify_progress: true
            }

            b2bua_forward(req, peer, @media)

            if ctx_get(:lasterr) == :ok do
              goto(hunting, "queued, prompt playing")
            else
              b2bua_reply(req, 500, "Server Internal Error")
              goto(releasing, "cannot place the call: #{inspect(ctx_get(:lasterr))}")
            end

          err ->
            b2bua_reply(req, 503, "Service Unavailable")
            scenario_failure("no media server: #{inspect(err)}")
        end

      {:dialog_terminated, _dlg, _reason} ->
        scenario_aborted("caller vanished before the INVITE")
    after
      60_000 -> scenario_failure("no INVITE received")
    end
  end

  # The hunt the provider drives, while the prompt plays. Same shape as
  # acd.exs: parked on {:serial_waiting, ms}, ringing on {:serial_attempting, …},
  # and the `after` re-armed on the wait or the ring timeout.
  state hunting do
    on_events do
      {:outbound, {:serial_waiting, ms, _at}} ->
        appdata_set(:wait_ms, ms)
        goto(loop, "parked, asking again in #{ms} ms")

      {:outbound, {:serial_attempting, uri, _at}} ->
        appdata_set(:wait_ms, nil)
        goto(loop, "ringing #{uri}")

      {:outbound, {:serial_not_reachable, uri, code, _at}} ->
        stay("#{uri} did not take it (#{inspect(code)})")

      {:outbound, {:serial_exhausted, _at}} ->
        b2bua_reply_on(:caller, last_uas_req(), 480, "Temporarily Unavailable")
        goto(releasing, "queue exhausted: no agent took the call")

      {:outbound, {code, resp, _trans, _dlg}} when code in 101..199 ->
        b2bua_forward_reply(resp)
        stay("provisional #{code}")

      # An agent took the call: stop the prompt FIRST, then bridge — the
      # framework attaches the two endpoints as it relays this 200.
      {:outbound, {200, resp, _trans, _dlg}} ->
        media_stop(kind: :player, leg: :inbound)
        b2bua_forward_reply(resp)
        goto(wait_ack, "an agent took the call")

      {:outbound, {code, resp, _trans, _dlg}} when code >= 300 ->
        b2bua_forward_reply(resp)

        if b2bua_hunting?() do
          stay("#{code}, the provider tries another target")
        else
          goto(releasing, "no agent took the call (#{code})")
        end

      # A CANCEL asks, it does not decide: stop the prompt, stop the hunt, and
      # tell the target still being rung — but while parked on {:wait, ms}
      # there is no outbound leg to relay it to, and the hunt is the only
      # thing to stop.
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
        goto(releasing, "caller hung up while waiting")

      {:dialog_terminated, _dlg, reason} ->
        media_stop(kind: :player, leg: :inbound)
        b2bua_cancel_forward()
        goto(releasing, "caller gone: #{inspect(reason)}")

      # Relay the media plane's events to the test, and stay put: a prompt
      # ending (loop: true, so only on error) is not the call's business.
      {:ms_event, res, ev} ->
        if pid = ctx_get(:test_pid), do: send(pid, {:ms_event, res, ev})
        stay("ms_event #{inspect(ev)}")
    after
      (appdata_get(:wait_ms) || b2bua_ring_timeout() || @default_ring_timeout) ->
        b2bua_try_next()
        goto(loop, "asking the provider for a target")
    end
  end

  state cancelling do
    on_events do
      {:outbound, {487, _resp, _trans, _dlg}} ->
        goto(releasing, "caller abandoned, target confirmed")

      {:outbound, {200, _resp, _trans, _dlg}} ->
        b2bua_send_BYE()
        goto(releasing, "target answered after the caller abandoned; hung up")

      {:outbound, {code, _resp, _trans, _dlg}} when code in 100..199 ->
        stay("provisional #{code} after cancel")

      {:outbound, {code, _resp, _trans, _dlg}} when code >= 300 ->
        goto(releasing, "caller abandoned, target answered #{code}")

      {:outbound, {:dialog_terminated, _dlg, _reason}} ->
        goto(releasing, "caller abandoned, outbound leg gone")

      {:dialog_terminated, _dlg, _reason} ->
        goto(releasing, "caller abandoned")
    after
      32_000 -> goto(releasing, "caller abandoned, target never concluded")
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

  # The call is up: the prompt is already stopped, `bridge/1` is the relay.
  state connected do
    bridge()

    on_events do
      {:bridge, :caller_hung_up, _} -> goto(releasing, "caller hung up")
      {:bridge, :callee_hung_up, _} -> goto(releasing, "agent hung up")
      {:bridge, :session_expired, %{leg: leg}} -> goto(releasing, "session timer on #{leg}")
      {:bridge, :max_duration, _} -> goto(releasing, "maximum call duration")

      {:bridge, :media_lost, %{reason: reason}} ->
        goto(releasing, "media plane gone: #{reason}")

      {:ms_event, res, ev} ->
        if pid = ctx_get(:test_pid), do: send(pid, {:ms_event, res, ev})
        stay("ms_event #{inspect(ev)}")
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
end
