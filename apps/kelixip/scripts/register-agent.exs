# Reference kelixip registrar script for a domain whose users may be queue
# agents: registrar-chat.exs — the registration, the presence reports, the
# delivery of the messages stored while the user had no device reachable
# (chat-basic-plan, C8) — plus the agent login of lot A5 in its autologin
# mode: **register = login**.
#
# A member declared `autologin: true` in a queue logs in when it registers and
# logs out when its registration goes — an explicit un-REGISTER, a lost
# connection, a refresh that never came. The script does not decide who is an
# agent: after each 200 OK that leaves the AOR registered it calls
# `Kelix.Mod.Queue.agent_login/2`, and on each way a registration ends it calls
# `agent_logout/2`; the module applies the login only to the members declared
# autologin and answers :ok for everyone else, so this script can serve every
# user of the domain. A member without the flag logs in by SUBSCRIBE to the
# queue instead (`subscribe-agent.exs`) and is untouched here.
#
# One instance is spawned per inbound REGISTER dialog — per device — by
# Kelix.Router → Kelix.InstancePool. The served domain is injected into the
# context (sip_ctx.domain) by the router.
#
# The registration handling is registrar-chat.exs's: the digest on the served
# domain, the save, the presence report on every change, the Silo flush after
# the 200 and never before. The login rides the same three events as the
# presence reports — a REGISTER saved, the connection dropped, the
# registration not refreshed in time — plus the explicit un-REGISTER.

defmodule Kelix.RegisterAgent do
  use SIP.Scenario
  require Logger

  uas(:register)

  # Declared so the load-time contract (§5.3) refuses this script when any
  # module is missing, instead of letting the first REGISTER die on an
  # undefined function.
  config(uses_modules: [:registrar, :auth_db, :presence, :silo, :queue])

  # The {:REGISTER, …} is already queued by the dialog layer; wait for it.
  state initial_state do
    goto(wait_register)
  end

  # The REGISTER itself needs no carrying around: on_events stores the inbound
  # request in the context, and last_uas_req() reads it back in any later state.
  state wait_register do
    on_events do
      {:REGISTER, _req, _trans_pid, _dialog_pid} ->
        goto(process_register, "registering")

      # The connection this UA registered over is gone. Over a connected transport
      # that IS the end of the registration: the binding names a flow nothing can
      # reach any more. Over UDP nothing dies, and the net is the dialog's own
      # `:registerexpire` timer, which stops it `:normal` — the clause below.
      {:dialog_terminated, _dialog_pid, :transport_down} ->
        Kelix.Mod.Presence.registration_ended(sip_ctx, appdata_get(:registration_aor))
        agent_logout(sip_ctx, last_uas_req())
        scenario_aborted("client connection lost")

      {:dialog_terminated, _dialog_pid, _reason} ->
        Kelix.Mod.Presence.registration_ended(sip_ctx, appdata_get(:registration_aor))
        agent_logout(sip_ctx, last_uas_req())
        scenario_success("registration ended")
    after
      5_000 ->
        scenario_failure("registration idle timeout")
    end
  end

  state process_register do
    req = last_uas_req()

    case Kelix.Mod.AuthDb.authenticate(req, sip_ctx.domain, identity: :to) do
      {:requireauth, stale} ->
        params =
          Kelix.Auth.challenge_params(sip_ctx.domain,
            stale: stale,
            algorithm: Kelix.Mod.AuthDb.challenge_algorithm()
          )

        SIP.Session.Registrar.challenge_registration(sip_ctx, req, params)
        # `back`, not a named state: this detour serves both the first REGISTER and
        # a refresh, and each caller resumes its own wait — with its own idle
        # timeout, which for a session already registered is the dialog's
        # :registerexpire rather than a fresh 5 s.
        goto(back, if(stale, do: "401 stale", else: "401 challenge"))

      {:ok, identity} ->
        case authorize_agent_identity(sip_ctx, identity) do
          {:ok, current_agent_aor} ->
            sip_ctx = remember_registration_identity(sip_ctx, identity, current_agent_aor)
            goto(save_registration, "REGISTER auth OK")

          :error ->
            # This script turns registration into a Queue login. Even when AuthDb
            # allows a warn/off trunk mismatch, no Queue hook may run for an
            # identity other than the AOR pinned to this dialog.
            SIP.Session.Registrar.reject_registration(sip_ctx, req, 403, "Forbidden")
            goto(refused, "403 Forbidden")
        end

      # Answer and keep waiting — give a small grace window for the UA to send
      # a correct REGISTER
      {:reject, code, reason} ->
        SIP.Session.Registrar.reject_registration(sip_ctx, req, code, reason)
        goto(refused, "#{code} #{reason}")
    end
  end

  state save_registration do
    req = last_uas_req()

    case Kelix.Mod.Registrar.save_authorized(sip_ctx, req, appdata_get(:registration_aor)) do
      {:registered, granted} ->
        sip_ctx = remember_registration_flow(sip_ctx, req)
        SIP.Session.Registrar.accept_registration(sip_ctx, req, granted)
        Kelix.Mod.Presence.registration_changed(sip_ctx)
        # After the 200: what was kept for this AOR, to the devices just bound.
        Kelix.Mod.Silo.flush(sip_ctx, req)
        # After the 200 as well: register = login, for the autologin members.
        agent_login(sip_ctx, req)
        goto(wait_refresh, "200 OK")

      {:unregistered, granted} ->
        sip_ctx = remember_registration_flow(sip_ctx, req)
        SIP.Session.Registrar.accept_registration(sip_ctx, req, granted)
        Kelix.Mod.Presence.registration_changed(sip_ctx)
        # The explicit un-REGISTER ends the login as it ends the registration.
        agent_logout(sip_ctx, req)
        scenario_success("unregistered")

      # RFC 3261 §10.3 step 7: the 423 MUST carry Min-Expires, otherwise the client
      # has no way to know what to ask for. Passing the bound as an integer is what
      # tells reject_registration to put it there.
      {:error, {423, reason}} ->
        min = Kelix.Mod.Registrar.min_expires(sip_ctx.domain)
        SIP.Session.Registrar.reject_registration(sip_ctx, req, 423, min)
        goto(refused, "423 #{reason} (min #{min})")

      # The store is down or wedged — Kelix.Module.safe_call/3 degrades to this
      # instead of blocking us (§8.2). 503, not 500: nothing is broken, the service
      # is momentarily unavailable and the client should retry — and we must still
      # be here when it does (see the 403 above).
      {:error, reason} when reason in [:down, :timeout] ->
        Logger.error(module: __MODULE__, message: "Failed to save registration: #{reason}")
        SIP.Session.Registrar.reject_registration(sip_ctx, req, 503, "Service Unavailable")
        goto(refused, "503 store down")

      # 400 (no Contact, bad wildcard) / 403 (too many contacts): one request is
      # refused, the AOR's existing bindings are untouched, and so is this session.
      {:error, {code, reason}} ->
        SIP.Session.Registrar.reject_registration(sip_ctx, req, code, reason)
        goto(refused, "#{code} #{reason}")
    end
  end

  # A refused REGISTER changed nothing: the session is registered exactly when it
  # was before, and waits accordingly — for a first REGISTER that works, or for
  # the refresh of the registration it still holds.
  state refused do
    case Kelix.Mod.Registrar.remaining_ms(sip_ctx, appdata_get(:registration_aor)) do
      0 -> goto(wait_register, "not registered")
      _still_running -> goto(wait_refresh, "registration still running")
    end
  end

  state wait_refresh do
    on_events do
      {:REGISTER, _req, _trans_pid, _dialog_pid} ->
        goto(process_register, "registering")

      {:dialog_terminated, _dialog_pid, :transport_down} ->
        Kelix.Mod.Presence.registration_ended(sip_ctx, appdata_get(:registration_aor))
        agent_logout(sip_ctx, last_uas_req())
        scenario_aborted("client connection lost")

      {:dialog_terminated, _dialog_pid, _reason} ->
        Kelix.Mod.Presence.registration_ended(sip_ctx, appdata_get(:registration_aor))
        agent_logout(sip_ctx, last_uas_req())
        scenario_success("registration ended")
    after
      # No refresh came before the registration lapsed in the registrar.
      Kelix.Mod.Registrar.remaining_ms(sip_ctx, appdata_get(:registration_aor)) ->
        Kelix.Mod.Presence.registration_ended(sip_ctx, appdata_get(:registration_aor))
        agent_logout(sip_ctx, last_uas_req())
        scenario_success("registration not refreshed")
    end
  end

  # ── the autologin hooks (lot A5) ─────────────────────────────────────────────

  # Called only after save_authorized/3 succeeds. A refused refresh therefore
  # cannot replace the flow that registration_ended/2 may unpublish.
  defp remember_registration_flow(sip_ctx, req) do
    SIP.Context.appdata_set(
      sip_ctx,
      :registration_flow,
      SIP.Msg.Ops.arrival_flow(req)
    )
  end

  # The current digest must prove the current To, and that To must still be the
  # first AOR pinned to this dialog. Checking both before changing appdata keeps a
  # refused refresh from replacing the proof used by the termination hooks.
  defp authorize_agent_identity(sip_ctx, identity) do
    current = agent_aor(identity)
    pinned = SIP.Context.appdata_get(sip_ctx, :registration_aor)

    cond do
      is_nil(current) -> :error
      is_nil(pinned) -> {:ok, current}
      canonical_aor(pinned) == current -> {:ok, current}
      true -> :error
    end
  end

  # Pin the first authorized AOR to this dialog. The Queue proof is refreshed only
  # after authorize_agent_identity/2 has proved that it names that same AOR.
  defp remember_registration_identity(sip_ctx, identity, current_agent_aor) do
    sip_ctx =
      if SIP.Context.appdata_get(sip_ctx, :registration_aor) do
        sip_ctx
      else
        SIP.Context.appdata_set(
          sip_ctx,
          :registration_aor,
          Map.fetch!(identity, :registration_aor)
        )
      end

    SIP.Context.appdata_set(sip_ctx, :agent_aor, current_agent_aor)
  end

  defp agent_aor(%{user: user, realm: realm, registration_aor: registration_aor}) do
    verified = canonical_aor(%SIP.Uri{scheme: "sip:", userpart: user, domain: realm})
    authorized = canonical_aor(registration_aor)

    if verified && authorized && verified.userpart == authorized.userpart &&
         verified.domain == authorized.domain,
       do: verified,
       else: nil
  end

  defp agent_aor(_identity), do: nil

  defp canonical_aor(%SIP.Uri{userpart: user, domain: domain})
       when is_binary(user) and is_binary(domain) do
    %SIP.Uri{
      scheme: "sip:",
      userpart: String.downcase(user),
      domain: domain |> Kelix.Domains.nominal() |> String.downcase()
    }
  end

  defp canonical_aor(_aor), do: nil

  # Before the first successful authentication this is nil: an unauthenticated To
  # must never log an agent in or out. The value is canonical, so alias refresh and
  # un-REGISTER operate on the same Queue member as the original REGISTER.
  defp aor_of(sip_ctx, _req),
    do: SIP.Context.appdata_get(sip_ctx, :agent_aor)

  # Register = login. The queue module applies it only to the members declared
  # autologin and answers :ok for everyone else.
  defp agent_login(sip_ctx, req) do
    case aor_of(sip_ctx, req) do
      nil ->
        :ok

      aor ->
        case Kelix.Mod.Queue.agent_login(sip_ctx, aor) do
          :ok ->
            :ok

          {:error, reason} ->
            Logger.warning(
              module: __MODULE__,
              message:
                "agent login of #{aor.userpart}@#{aor.domain} not applied: #{inspect(reason)}"
            )
        end
    end
  end

  # The registration is gone — un-REGISTER, lost connection, lapsed: the
  # autologin member is logged out.
  defp agent_logout(sip_ctx, req) do
    case aor_of(sip_ctx, req) do
      nil ->
        :ok

      aor ->
        case Kelix.Mod.Queue.agent_logout(sip_ctx, aor) do
          :ok ->
            :ok

          {:error, reason} ->
            Logger.warning(
              module: __MODULE__,
              message:
                "agent logout of #{aor.userpart}@#{aor.domain} not applied: #{inspect(reason)}"
            )
        end
    end
  end

  # Cooperative shutdown (§5.3): a registrar has no BYE/media to release.
  on_shutdown do
    scenario_aborted("Registrar stopped gracefully")
  end
end
