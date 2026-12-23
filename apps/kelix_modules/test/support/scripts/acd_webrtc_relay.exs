# Test scenario for the queue SBB's media-relay option: `Queue.SBB.queue/1`
# with `media: {:mediaserver, …}` and `profile: :webrtc_if_supported`, driven
# end to end by queue_webrtc_relay_test.exs. The block connects the media plane
# itself — this script never calls media_connect/0 — and the host owns it from
# the :connected return on (releasing below), which is the ownership contract
# the option documents.
#
# The Request-URI's user part picks the variant under test:
#   "support"    — media relay + the WebRTC offer ladder (the option);
#   "nomedia"    — :profile without :media, refused by the block;
#   "badprofile" — an unknown :profile, refused by the block.
#
# Every block return is also sent to the process registered as
# :acd_relay_probe when there is one, so the test asserts the verdict itself,
# not only the SIP response it produced.
defmodule KelixModTest.AcdWebrtcRelay do
  use SIP.Scenario
  use SBB.Call
  use Kelix.Mod.Queue

  uas(:invite)

  config(uses_modules: [:queue])

  @media {:mediaserver,
          inbound: [webrtc: :if_offered, media: :audio],
          outbound: [media: :audio],
          transcode: [audio: :avoid, video: :avoid]}

  state initial_state do
    goto(wait_invite)
  end

  state wait_invite do
    on_events do
      {:INVITE, req, _trans, _dlg} ->
        b2bua_reply(req, 100, "Trying")

        case Map.get(req, :ruri) do
          %SIP.Uri{userpart: "nomedia"} -> goto(placing_nomedia)
          %SIP.Uri{userpart: "badprofile"} -> goto(placing_badprofile)
          _ -> goto(placing)
        end

      {:dialog_terminated, _dlg, _reason} ->
        scenario_aborted("caller vanished before the INVITE")
    after
      60_000 -> scenario_failure("no INVITE received")
    end
  end

  state placing do
    Queue.SBB.queue(media: @media, profile: :webrtc_if_supported)

    on_events do
      {:queue, :connected, _} = event ->
        probe(event)
        goto(connected, "an agent took the call")

      {:queue, :unavailable, %{reason: :no_media_server}} = event ->
        probe(event)
        scenario_success("no media plane, as the test asked")

      {:queue, _outcome, _data} = event ->
        probe(event)
        scenario_failure("unexpected queue return: #{inspect(event)}")
    after
      30_000 -> scenario_failure("no queue return")
    end
  end

  state placing_nomedia do
    Queue.SBB.queue(profile: :webrtc_if_supported)

    on_events do
      {:queue, :failed, %{reason: :profile_needs_media_server}} = event ->
        probe(event)
        scenario_success("profile without media refused, as the test asked")

      {:queue, _outcome, _data} = event ->
        probe(event)
        scenario_failure("unexpected queue return: #{inspect(event)}")
    after
      30_000 -> scenario_failure("no queue return")
    end
  end

  state placing_badprofile do
    Queue.SBB.queue(media: @media, profile: :sctp_maybe)

    on_events do
      {:queue, :failed, %{reason: :unknown_offer_profile}} = event ->
        probe(event)
        scenario_success("unknown profile refused, as the test asked")

      {:queue, _outcome, _data} = event ->
        probe(event)
        scenario_failure("unexpected queue return: #{inspect(event)}")
    after
      30_000 -> scenario_failure("no queue return")
    end
  end

  # The call is up: the media plane is this script's from here on — the block
  # handed it over with :connected — and releasing frees it like any media
  # script (acd-media.exs).
  state connected do
    bridge()

    on_events do
      {:bridge, :caller_hung_up, _} -> goto(releasing, "caller hung up")
      {:bridge, :callee_hung_up, _} -> goto(releasing, "agent hung up")
      {:bridge, :session_expired, %{leg: leg}} -> goto(releasing, "session timer on #{leg}")
      {:bridge, :max_duration, _} -> goto(releasing, "maximum call duration")
      {:bridge, :media_lost, %{reason: reason}} -> scenario_failure("media lost: #{reason}")

      {:bridge, :interrupted, %{message: message}} ->
        scenario_failure("bridge interrupted: #{message}")

      {:ms_event, _server, :server_disconnected} ->
        b2bua_send_BYE()
        b2bua_reply(last_uas_req(), 200, "OK")
        goto(releasing, "media server gone")
    end
  end

  state releasing do
    media_cleanup_ressources()
    scenario_success("call released")
  end

  on_shutdown do
    media_cleanup_ressources()
    scenario_aborted("controller asked to stop")
  end

  # ── helpers ──────────────────────────────────────────────────────────────────

  defp probe(event) do
    if pid = Process.whereis(:acd_relay_probe), do: send(pid, {:queue_return, event})
    :ok
  end
end
