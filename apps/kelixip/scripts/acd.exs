# Reference ACD script, ringback form (lot A6 of docs/design/acd-plan.md, design
# docs/design/DESIGN-ACD.md §8): a call to a queue of the ACD domain waits and
# rings the next available agent, decided by the queue — the script only walks
# the hunt the queue drives.
#
# Wiring (domains.toml), one block for the whole ACD:
#
#     [[domain]]
#     name = "acd.example.com"
#
#       [[domain.call]]
#       default = true
#       script  = "acd.exs"
#
#       [[domain.presence]]
#       event-package = "presence"
#       subscribe     = "subscribe-agent.exs"
#
# The queue is the Request-URI's user part on this (ACD) domain:
# `support@acd.example.com` is the queue `support`, and `Kelix.Mod.Queue.peer/2`
# hands back the peer whose hunt the queue drives — `provider`, `fork: :serial`,
# `notify_progress: true`. The agents log in with `subscribe-agent.exs` (or
# `register-agent.exs` in autologin mode), not with this script.
#
# One instance is spawned per inbound INVITE by Kelix.Router → Kelix.InstancePool.
# The served domain is injected into the context (sip_ctx.domain) by the router.

defmodule Kelix.ACD do
  use SIP.Scenario
  use SBB.Call

  uas(:invite)

  # Declared so the load-time contract (§5.3) refuses this script when the queue
  # module is missing, instead of failing on the first INVITE.
  config(uses_modules: [:queue])

  # The bound on one agent's ring when the queue named none (it always does —
  # `ring_timeout` on the queue — this is only the backstop).
  @default_ring_timeout 20_000

  state initial_state do
    goto(wait_invite)
  end

  # The {:INVITE, …} that created this instance is already in our mailbox.
  state wait_invite do
    on_events do
      {:INVITE, req, _trans, _dlg} ->
        b2bua_reply(req, 100, "Trying")
        # Ringback: the caller hears something while the queue hunts (design
        # decision 7). No media — the early-media form with a prompt is lot A8.
        b2bua_reply(req, 180, "Ringing")

        slug = queue_slug(req)

        case Kelix.Mod.Queue.peer(sip_ctx, slug) do
          {:ok, peer} ->
            b2bua_forward(req, peer, false)

            if ctx_get(:lasterr) == :ok do
              goto(hunting, "queued on #{slug}")
            else
              b2bua_reply(req, 500, "Server Internal Error")
              scenario_failure("cannot place the call: #{inspect(ctx_get(:lasterr))}")
            end

          {:error, :unknown_queue} ->
            b2bua_reply(req, 404, "Not Found")
            scenario_failure("no queue named #{inspect(slug)} on this domain")

          # declared, but nobody logged in and join_empty is false
          {:error, :empty} ->
            b2bua_reply(req, 480, "Temporarily Unavailable")
            scenario_success("no agent logged in")

          {:error, reason} ->
            b2bua_reply(req, 503, "Service Unavailable")
            scenario_failure("queue module unavailable: #{inspect(reason)}")
        end

      {:dialog_terminated, _dlg, _reason} ->
        scenario_aborted("caller vanished before the INVITE")
    after
      60_000 -> scenario_failure("no INVITE received")
    end
  end

  # The hunt the queue drives. What is specific to a queue is the waiting: the
  # provider answers `{:wait, ms}` while nobody is available — the caller is
  # parked, nothing is dialled — and the scenario asks again after `ms`. While
  # an agent rings, the `after` is the ring timeout the queue named for this
  # attempt (`b2bua_ring_timeout/0`), and when it expires the hunt is asked for
  # the next target (`b2bua_try_next/0`).
  state hunting do
    on_events do
      # Nobody available: park, and ask again when the queue says.
      {:outbound, {:serial_waiting, ms, _at}} ->
        appdata_set(:wait_ms, ms)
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
      # `b2bua_reply_on(:caller, …)` because this event's leg is the outbound one
      # — which does not even exist while the hunt is parked — and the answer is
      # the caller's.
      {:outbound, {:serial_exhausted, _at}} ->
        b2bua_reply_on(:caller, last_uas_req(), 480, "Temporarily Unavailable")
        scenario_success("queue exhausted: no agent took the call")

      # 18x from an agent: relayed — Alice already heard our 180, and relaying
      # a 183 with SDP would pin the call to an agent the hunt has not chosen.
      {:outbound, {code, resp, _trans, _dlg}} when code in 101..199 ->
        b2bua_forward_reply(resp)
        stay("provisional #{code}")

      {:outbound, {200, resp, _trans, _dlg}} ->
        b2bua_forward_reply(resp)
        goto(wait_ack, "an agent took the call")

      {:outbound, {code, resp, _trans, _dlg}} when code >= 300 ->
        b2bua_forward_reply(resp)

        if b2bua_hunting?() do
          stay("#{code}, the queue tries another agent")
        else
          # The hunt is over: this final IS the answer of the call.
          scenario_success("no agent took the call (#{code})")
        end

      # A CANCEL asks, it does not decide (RFC 3261 §16.7): the agent being rung
      # may still pick up. Stop the search AND tell the agent.
      {:CANCEL, req, _trans, _dlg} ->
        b2bua_cancel_forward()
        b2bua_forward(req)
        goto(cancelling, "caller cancelled")

      {:BYE, req, _trans, _dlg} ->
        b2bua_cancel_forward()
        b2bua_reply(req, 200, "OK")
        scenario_success("caller hung up while waiting in the queue")

      # The caller's leg is over without the caller having said so. Nobody is
      # left to hunt for, so stop the agent still being rung.
      {:dialog_terminated, _dlg, reason} ->
        b2bua_cancel_forward()
        scenario_aborted("caller gone: #{inspect(reason)}")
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
        scenario_aborted("caller abandoned, agent confirmed")

      {:outbound, {200, _resp, _trans, _dlg}} ->
        b2bua_send_BYE()
        scenario_success("agent answered after the caller abandoned; hung up")

      {:outbound, {code, _resp, _trans, _dlg}} when code in 100..199 ->
        stay("provisional #{code} after cancel")

      {:outbound, {code, _resp, _trans, _dlg}} when code >= 300 ->
        scenario_aborted("caller abandoned, agent answered #{code}")

      {:outbound, {:dialog_terminated, _dlg, _reason}} ->
        scenario_aborted("caller abandoned, agent leg gone")

      {:dialog_terminated, _dlg, _reason} ->
        scenario_aborted("caller abandoned")
    after
      32_000 -> scenario_aborted("caller abandoned, agent never concluded")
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
        scenario_failure("no ACK from the caller")
    end
  end

  # The call is up: `bridge/1` is the relay, as in direct-call.exs.
  state connected do
    bridge()

    on_events do
      {:bridge, :caller_hung_up, _} ->
        scenario_success("call relayed and ended: caller hung up")

      {:bridge, :callee_hung_up, _} ->
        scenario_success("call relayed and ended: agent hung up")

      {:bridge, :session_expired, %{leg: leg}} ->
        scenario_success("session timer expired on the #{leg}'s leg")

      {:bridge, :max_duration, _} ->
        scenario_success("maximum call duration reached")

      {:bridge, :media_lost, %{reason: reason}} ->
        scenario_failure("media plane gone from a call that has none: #{reason}")

      {:bridge, :interrupted, %{message: message}} ->
        scenario_failure("bridge interrupted with nothing to do: #{inspect(message)}")
    end
  end

  on_shutdown do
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
