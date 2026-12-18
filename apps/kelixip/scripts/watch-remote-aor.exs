# Watch one remote AOR behind a third-party SIP proxy — lot E3 of
# docs/design/acd-proxy-exterieur.md.
#
# One instance is launched per (proxy slug, AOR, package) by the sip_servers
# service (Kelix.InstancePool.launch), with no SIP request behind it: what it
# was asked to do is its `run_args` —
#
#     %{"domain" => queue domain, "slug" => proxy slug, "aor" => "user@host",
#       "user" => user part, "package" => "presence" | "dialog",
#       "target" => %SIP.Uri{}} — the AOR stamped on the proxy's resolved hop.
#
# The instance SUBSCRIBEs the AOR through the proxy (the Request-URI stays the
# AOR, the destination is the proxy's) and reports every NOTIFY to
# Kelix.Mod.Presence, on the queue's domain, for the user part of the AOR:
#
#   * package "presence" — the NOTIFY's document, on the "presence" package,
#     under the source :"sip_servers:<slug>:presence";
#   * package "dialog" — the NOTIFY's dialog document on the "dialog" package,
#     AND its translation on the "presence" package: the RPID activity
#     `on-the-phone` while one dialog is confirmed, withdrawn otherwise — the
#     same reading DialogState makes of a local dialog — under the source
#     :"sip_servers:<slug>:dialog".
#
# Each reporter kind has its own source: the presence collection keeps one
# entry per (resource, source) and resolves the latest report, so a watcher
# sharing the probes' source (:"sip_servers:<slug>") would overwrite their
# entry and withdraw it on its death. Distinct sources let each report stand
# and fall on its own.
#
# The frame does what a watcher never writes: the 200 to every NOTIFY, the
# refresh at half the granted lifetime, and exactly one
# {:subscription_terminated, …} whichever way the subscription ended. The
# end — termination, dialog dead, instance stopped — withdraws what this
# instance reported (Presence also monitors the reporter, so a death withdraws
# on its own); the service relaunches what is still wanted.
#
# No credentials are sent (open point 1 of the design): a proxy that
# challenges the SUBSCRIBE refuses it, and the instance ends.

defmodule Kelix.WatchRemoteAor do
  use SIP.Scenario
  require Logger

  # Declared so the load-time contract refuses this script when the presence
  # module is missing, instead of letting the first NOTIFY die on an undefined
  # function.
  config(uses_modules: [:presence])

  state initial_state do
    case SIP.Context.appdata_get(sip_ctx, :run_args) do
      %{
        "domain" => domain,
        "slug" => slug,
        "aor" => aor,
        "user" => user,
        "package" => package,
        "target" => target
      }
      when is_binary(domain) and is_binary(slug) and is_binary(aor) and is_binary(user) and
             package in ["presence", "dialog"] and is_struct(target, SIP.Uri) ->
        appdata_set(:watch, %{
          domain: domain,
          slug: slug,
          aor: aor,
          user: user,
          package: package,
          target: target,
          source: String.to_atom("sip_servers:#{slug}:#{package}")
        })

        goto(subscribing, "watch #{aor} (#{package}) through #{slug}")

      other ->
        Logger.error(module: __MODULE__, message: "watch-remote-aor: bad run_args #{inspect(other)}")
        scenario_failure("bad run_args")
    end
  end

  state subscribing do
    watch = appdata_get(:watch)
    send_SUBSCRIBE(watch.target, watch.package)

    on_events do
      {100, _rsp, _trans_pid, _dialog_pid} ->
        stay("100 Trying")

      # The first NOTIFY may arrive before its own 200 (UDP reorders); the
      # dialog has already answered it.
      {:NOTIFY, req, _trans_pid, _dialog_pid} ->
        report(sip_ctx, notified_document(req))
        goto(watching, "early NOTIFY")

      {200, rsp, trans_pid, _dialog_pid} ->
        process_sip_reply(rsp, trans_pid)
        goto(watching, "200 OK")

      {code, _rsp, _trans_pid, _dialog_pid} when code in 400..699 ->
        scenario_failure("SUBSCRIBE refused with #{code}")

      {:subscription_terminated, _ref, reason} ->
        scenario_success("subscription ended before starting: #{reason}")
    after
      32_000 ->
        scenario_failure("no answer to the SUBSCRIBE")
    end
  end

  state watching do
    on_events do
      {:NOTIFY, req, _trans_pid, _dialog_pid} ->
        report(sip_ctx, notified_document(req))
        stay("NOTIFY")

      # The answer to the refresh the dialog sent on our behalf.
      {200, rsp, trans_pid, _dialog_pid} ->
        process_sip_reply(rsp, trans_pid)
        stay("refresh accepted")

      # A notifier that restarted lost the subscription: ask again, on a new
      # dialog.
      {481, _rsp, _trans_pid, _dialog_pid} ->
        goto(subscribing, "481: subscription lost, subscribing again")

      {code, _rsp, _trans_pid, _dialog_pid} when code in 400..699 ->
        scenario_failure("refresh refused with #{code}")

      {:subscription_terminated, _ref, reason} ->
        withdraw(sip_ctx)
        scenario_success("subscription ended: #{reason}")

      {:dialog_terminated, _dialog_pid, _reason} ->
        withdraw(sip_ctx)
        scenario_success("dialog ended")
    end
  end

  on_shutdown do
    scenario_aborted("watcher stopped")
  end

  # ── reporting ────────────────────────────────────────────────────────────────

  # One NOTIFY's document, reported on the queue's domain for the AOR's user
  # part. The final NOTIFY carries no body: there is nothing to report, and the
  # termination that follows withdraws.
  defp report(sip_ctx, {:ok, doc}) do
    watch = SIP.Context.appdata_get(sip_ctx, :watch)

    case watch.package do
      "presence" ->
        Kelix.Mod.Presence.report(watch.domain, watch.user, watch.source, doc, "presence")

      "dialog" ->
        Kelix.Mod.Presence.report(watch.domain, watch.user, watch.source, doc, "dialog")

        Kelix.Mod.Presence.report(
          watch.domain,
          watch.user,
          watch.source,
          presence_of(watch, doc),
          "presence"
        )
    end

    :ok
  end

  defp report(_sip_ctx, {:error, _reason}), do: :ok

  # The dialog document read as a presence one, as DialogState reads a local
  # dialog: on the phone while one call is confirmed, nothing otherwise (the
  # report is withdrawn, and the probes' own report shows through).
  defp presence_of(watch, %SIP.DialogInfo.Doc{dialogs: dialogs}) when is_list(dialogs) do
    if Enum.any?(dialogs, &(&1.state == :confirmed)) do
      SIP.Presence.Doc.new("sip:#{watch.user}@#{watch.domain}", :open, activity: :on_the_phone)
    end
  end

  defp presence_of(_watch, _doc), do: nil

  # Everything this instance said goes, on the packages it said it on.
  defp withdraw(sip_ctx) do
    watch = SIP.Context.appdata_get(sip_ctx, :watch)
    Kelix.Mod.Presence.report(watch.domain, watch.user, watch.source, nil, watch.package)

    if watch.package == "dialog" do
      Kelix.Mod.Presence.report(watch.domain, watch.user, watch.source, nil, "presence")
    end

    :ok
  end
end
