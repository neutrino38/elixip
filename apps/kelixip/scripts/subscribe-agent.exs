# The ACD login script, SUBSCRIBE half (lot A5 of docs/design/acd-plan.md,
# design docs/design/DESIGN-ACD.md §5): an agent logs into a queue by
# subscribing to it —
#
#     SUBSCRIBE sip:support@acd.example.com
#     From: <sip:alice@example.com>
#     Event: presence
#
# which is what a terminal sends when the queue is added to its contacts. One
# instance is spawned per inbound SUBSCRIBE dialog by Kelix.Router →
# Kelix.InstancePool, on the ACD domain's `[[domain.presence]]` block.
#
# The login is the AOR's, and only the digest proves it: the subscriber is
# authenticated on the realm of its OWN domain (`realm: :from_domain`) — the
# SUBSCRIBE is addressed to the queue on acd.example.com, but the account
# behind its From is alice@example.com, and a credential minted for
# acd.example.com proves nothing about alice. A `From` or a
# `P-Asserted-Identity` alone is never accepted. `agent_login/3` then refuses
# a subscriber who is not a member of the queue, and a member declared
# `autologin: true` — that one's login is its REGISTER (`register-agent.exs`).
#
# The lifetime of the login is the lifetime of the subscription: the end — an
# un-SUBSCRIBE (`Expires: 0`), an expiry, a dead flow — is the dialog's
# `:subscription_terminated`, and `agent_logout/3` runs there.
#
# The SUBSCRIBE is also a real presence subscription to the queue: the queue
# states its own presence (`Kelix.Mod.Presence.report/4`, source `:queue`), so
# the agent's NOTIFY carries `open` while the queue exists, and ends
# `noresource` when the queue is deleted.

defmodule Kelix.SubscribeAgent do
  use SIP.Scenario
  use Kelix.Mod.AuthDb
  require Logger

  uas(:presence)

  # Declared so the load-time contract (§5.3) refuses this script when any
  # module is missing, instead of letting the first SUBSCRIBE die on an
  # undefined function.
  config(uses_modules: [:presence, :auth_db, :queue])

  # The {:SUBSCRIBE, …} is already queued by the dialog layer; wait for it.
  state initial_state do
    goto(wait_subscribe)
  end

  state wait_subscribe do
    on_events do
      {:SUBSCRIBE, _req, _trans_pid, _dialog_pid} ->
        goto(authenticate_agent, "SUBSCRIBE received")

      {:dialog_terminated, _dialog_pid, :transport_down} ->
        scenario_aborted("agent connection lost")

      {:dialog_terminated, _dialog_pid, _reason} ->
        scenario_success("subscription dialog ended")
    after
      32_000 ->
        scenario_failure("no SUBSCRIBE received")
    end
  end

  # WHO is the agent? The digest on the realm of its own From — 401, not 407:
  # the presence server is the notifier of the resource, not a proxy (RFC 3261
  # §22.1). A refresh comes back here too and is re-authenticated, so a
  # subscription is never extended for hours by anyone who can guess a Call-ID.
  state authenticate_agent do
    AuthDb.SBB.authenticate(realm: :from_domain, code: 401)

    on_events do
      {:auth, :authenticated, %{user: user, realm: realm}} ->
        appdata_set(:agent_aor, %SIP.Uri{scheme: "sip:", userpart: user, domain: realm})
        goto(login, "SUBSCRIBE authenticated as #{user}@#{realm}")

      {:auth, :caller_gone, %{reason: reason}} ->
        scenario_aborted("agent vanished while challenged: #{inspect(reason)}")

      # A UA replays a challenge within a second. What does not is a scanner, or
      # a phone with a wrong password: end the instance rather than hold a slot.
      {:auth, :timeout, _} ->
        scenario_success("no credentials came back")

      {:auth, :refused, %{attempts: attempts}} ->
        scenario_success("gave up on this agent after #{attempts} refused attempts")

      {:auth, :cancelled, _} ->
        scenario_success("agent cancelled the challenged SUBSCRIBE")
    end
  end

  # The queue is the presentity — the Request-URI's user part on this (ACD)
  # domain; the proved AOR is the agent. Login first: a subscriber who is not
  # a member is refused and no subscription is created.
  state login do
    case queue_slug(sip_ctx) do
      nil ->
        reject_subscription(404, "Not Found")
        goto(refused, "404 no queue named")

      slug ->
        case Kelix.Mod.Queue.agent_login(sip_ctx, agent_aor(sip_ctx), queue: slug) do
          :ok ->
            goto(accept, "agent logged in to #{slug}")

          {:error, :unknown_queue} ->
            reject_subscription(404, "Not Found")
            goto(refused, "404 no such queue")

          {:error, :not_a_member} ->
            reject_subscription(403, "Forbidden")
            goto(refused, "403 not a member of #{slug}")

          {:error, :autologin} ->
            reject_subscription(403, "Forbidden")
            goto(refused, "403 this agent logs in by REGISTER")

          {:error, reason} ->
            Logger.error(
              module: __MODULE__,
              message: "queue module unavailable: #{inspect(reason)}"
            )

            reject_subscription(503, "Service Unavailable")
            goto(refused, "503 queue module #{inspect(reason)}")
        end
    end
  end

  state accept do
    case accept_subscription(
           package: ctx_get(:event_package),
           allow_events: Kelix.Domains.event_packages(sip_ctx.domain)
         ) do
      {:ok, sub} ->
        # The framework holds THIS subscription; the module holds who watches
        # what — the queue's own reported state, open while the queue exists.
        case Kelix.Mod.Presence.watch(sip_ctx, sub) do
          {:ok, nil} ->
            terminate_subscription(:noresource)
            goto(ending, "200 + NOTIFY noresource")

          {:ok, doc} ->
            notify(doc)
            goto(subscribed, "200 + NOTIFY")

          {:error, reason} ->
            Logger.error(module: __MODULE__, message: "presence store unavailable: #{reason}")
            terminate_subscription(:noresource)
            scenario_failure("presence store #{reason}")
        end

      # 406 / 423 have already gone out; the agent may ask again with what the
      # refusal told it. (The 489 never reaches here — the router raised it.)
      {:error, code} ->
        goto(refused, "#{code}")
    end
  end

  # A refusal ends the request, not the subscription: a refused REFRESH leaves
  # the one it refreshes running until its last granted lifetime (RFC 6665
  # §4.1.2.2). With no subscription running, a login this pass may have set is
  # undone — the agent stays logged out, as the refusal says.
  state refused do
    case last_subscription() do
      nil ->
        agent_logout(sip_ctx)
        goto(wait_subscribe, "no subscription yet")

      _running ->
        goto(subscribed, "the subscription runs on")
    end
  end

  # Logged in and subscribed. The state machine says which of the four happens:
  # the queue's state changes, the agent refreshes, or the subscription ends.
  state subscribed do
    on_events do
      # The queue is gone: its reported state went with it. Ends the
      # subscription, and the login with it.
      {:presence, :state, _resource, nil} ->
        terminate_subscription(:noresource)
        goto(ending, "queue gone: noresource")

      {:presence, :state, _resource, doc} ->
        notify(doc)
        stay("state pushed")

      # A refresh is another SUBSCRIBE on the same dialog: negotiated again,
      # authenticated again, logged in again.
      {:SUBSCRIBE, _req, _trans_pid, _dialog_pid} ->
        goto(authenticate_agent, "refresh")

      # The end of the subscription is the dialog's: it arms the granted
      # lifetime, sends the final NOTIFY and hands us exactly one of these. An
      # un-SUBSCRIBE (Expires: 0) takes the same path. The login goes with it.
      {:subscription_terminated, _ref, reason} ->
        agent_logout(sip_ctx)
        Kelix.Mod.Presence.unwatch(sip_ctx)
        scenario_success("subscription ended: #{reason}")

      {:dialog_terminated, _dialog_pid, :transport_down} ->
        agent_logout(sip_ctx)
        scenario_aborted("agent connection lost")

      {:dialog_terminated, _dialog_pid, _reason} ->
        agent_logout(sip_ctx)
        scenario_success("dialog ended")
    end
  end

  # We ended the subscription ourselves (the queue is gone): the dialog sends
  # the final NOTIFY and hands back the one `:subscription_terminated` every
  # end produces — the login goes there.
  state ending do
    on_events do
      {:subscription_terminated, _ref, reason} ->
        agent_logout(sip_ctx)
        Kelix.Mod.Presence.unwatch(sip_ctx)
        scenario_success("subscription ended: #{reason}")

      {:presence, :state, _resource, _doc} ->
        stay("subscription ending")

      {:dialog_terminated, _dialog_pid, :transport_down} ->
        agent_logout(sip_ctx)
        scenario_aborted("agent connection lost")

      {:dialog_terminated, _dialog_pid, _reason} ->
        agent_logout(sip_ctx)
        scenario_success("dialog ended")
    after
      32_000 ->
        agent_logout(sip_ctx)
        Kelix.Mod.Presence.unwatch(sip_ctx)
        scenario_failure("subscription did not end")
    end
  end

  # ── helpers ──────────────────────────────────────────────────────────────────

  # The queue this SUBSCRIBE is for: the presentity's user part — the initial
  # SUBSCRIBE names it in its Request-URI, a refresh reads it off the
  # subscription itself (`presentity_aor/1` knows which one to read).
  defp queue_slug(sip_ctx) do
    case SIP.Session.Notifier.presentity_aor(sip_ctx) do
      slug when is_binary(slug) and slug != "" -> slug
      _no_user -> nil
    end
  end

  # The AOR the digest proved, kept in the context from the authentication.
  defp agent_aor(sip_ctx), do: SIP.Context.appdata_get(sip_ctx, :agent_aor)

  # Log the proved agent out of the queue: idempotent, and a no-op for a
  # member whose login is its REGISTER.
  defp agent_logout(sip_ctx) do
    case {queue_slug(sip_ctx), agent_aor(sip_ctx)} do
      {slug, %SIP.Uri{} = aor} when is_binary(slug) ->
        Kelix.Mod.Queue.agent_logout(sip_ctx, aor, queue: slug)

      _incomplete ->
        :ok
    end
  end

  # Cooperative shutdown (§5.3). The collection drops us on its own — it monitors
  # the instances that watch — and the dialog sends the final NOTIFY as it goes.
  on_shutdown do
    scenario_aborted("Notifier stopped gracefully")
  end
end
