# Reference ACD script, ringback form (lot A6 of docs/design/acd-plan.md, design
# docs/design/DESIGN-ACD.md §8): a call to a queue of the ACD domain waits and
# rings the next available agent, decided by the queue — the script only walks
# the hunt the queue drives. Since lot A11 that walk is one verb,
# `Queue.SBB.queue()` (the block is the states this script used to carry); what
# stays here is what varies: the provisionals, and what each outcome means.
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
# `support@acd.example.com` is the queue `support`. The agents log in with
# `subscribe-agent.exs` (or `register-agent.exs` in autologin mode), not with
# this script.
#
# One instance is spawned per inbound INVITE by Kelix.Router → Kelix.InstancePool.
# The served domain is injected into the context (sip_ctx.domain) by the router.

defmodule Kelix.ACD do
  use SIP.Scenario
  use SBB.Call
  use Kelix.Mod.Queue

  uas(:invite)

  # Declared so the load-time contract (§5.3) refuses this script when the queue
  # module is missing, instead of failing on the first INVITE.
  config(uses_modules: [:queue])

  state initial_state do
    goto(wait_invite)
  end

  # The {:INVITE, …} that created this instance is already in our mailbox.
  state wait_invite do
    on_events do
      {:INVITE, req, _trans, _dlg} ->
        b2bua_reply(req, 100, "Trying")
        # Ringback: the caller hears something while the queue hunts (design
        # decision 7). No media — the early-media form with a prompt is
        # acd-media.exs.
        b2bua_reply(req, 180, "Ringing")
        goto(placing)

      {:dialog_terminated, _dlg, _reason} ->
        scenario_aborted("caller vanished before the INVITE")
    after
      60_000 -> scenario_failure("no INVITE received")
    end
  end

  # The queue hunt as one verb. The block answers the caller itself on the
  # outcomes that end the call (404 unknown queue, 480 nobody logged in or
  # max_wait over, 503 module down, 500 forward failed); what it returns is the
  # verdict, and this script says what each one means for the instance.
  state placing do
    Queue.SBB.queue()

    on_events do
      {:queue, :connected, _} ->
        goto(connected, "an agent took the call")

      {:queue, :exhausted, _} ->
        scenario_success("queue exhausted: no agent took the call")

      {:queue, :unknown_queue, %{slug: slug}} ->
        scenario_failure("no queue named #{inspect(slug)} on this domain")

      {:queue, :empty, _} ->
        scenario_success("no agent logged in")

      {:queue, :unavailable, %{reason: reason}} ->
        scenario_failure("queue module unavailable: #{inspect(reason)}")

      {:queue, :caller_left, data} ->
        case data do
          %{cause: :cancelled, code: code} ->
            scenario_aborted("caller cancelled while waiting (#{inspect(code)})")

          %{cause: :hung_up} ->
            scenario_success("caller hung up while waiting in the queue")

          %{cause: :gone, reason: reason} ->
            scenario_aborted("caller gone: #{inspect(reason)}")
        end

      {:queue, :failed, %{reason: reason, cause: cause}} ->
        scenario_failure("queue failed: #{inspect(reason)} (#{inspect(cause)})")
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
end
