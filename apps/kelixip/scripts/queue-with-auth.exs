# Reference ACD script, authenticated form (lot A11 of docs/design/acd-plan.md):
# `acd.exs` on the `Queue.SBB.queue()` block, with the `authenticate_caller`
# state of `direct-call-with-auth.exs` in front of it — the caller proves who
# it is before the call is placed in the queue. The queue block then relays the
# media through a media server; the connected state bridges and releases it.
# The queue is still the Request-URI's user part on the served (ACD) domain, and
# an unknown queue is still a 404 (answered by the block), whether or not the
# caller authenticated.
#
# Wiring (domains.toml): same as acd.exs, with script = "queue-with-auth.exs".
# The script refuses to load without both modules:
#
#       [[domain.call]]
#       default = true
#       script  = "queue-with-auth.exs"
#
# One instance is spawned per inbound INVITE by Kelix.Router → Kelix.InstancePool.
# The served domain is injected into the context (sip_ctx.domain) by the router.

defmodule Kelix.QueueWithAuth do
  use SIP.Scenario
  use SIP.Session.CallUAS
  use SBB.Call
  use Kelix.Mod.Queue
  use Kelix.Mod.AuthDb

  uas(:invite)

  # Declared so the load-time contract (§5.3) refuses this script when either
  # module is missing, instead of failing on the first INVITE.
  config(uses_modules: [:queue, :auth_db])

  # The realm the caller authenticates in. nil: the domain the call is served
  # on; `:from_domain`: the caller's own (From) domain, as subscribe-agent.exs
  # does; or an explicit domain string.
  @realm nil

  # Both legs terminate on the media server. The queue block connects the plane
  # after authentication; once the call is up, this script owns and releases it.
  @media {:mediaserver,
          inbound: [webrtc: :if_offered, media: :audio],
          outbound: [media: :audio],
          transcode: [audio: :avoid, video: :avoid]}

  state initial_state do
    goto(wait_invite)
  end

  # The {:INVITE, …} that created this instance is already in our mailbox.
  state wait_invite do
    on_events do
      {:INVITE, req, _trans, _dlg} ->
        b2bua_reply(req, 100, "Trying")
        goto(authenticate_caller, "INVITE received")

      {:dialog_terminated, _dlg, _reason} ->
        scenario_aborted("caller vanished before the INVITE")
    after
      60_000 -> scenario_failure("no INVITE received")
    end
  end

  # Who is calling? One verb: the block challenges, waits for the credentials,
  # verifies them and challenges again, and this script says what each outcome
  # means — as in direct-call-with-auth.exs.
  state authenticate_caller do
    AuthDb.SBB.authenticate(realm: @realm)

    on_events do
      {:auth, :authenticated, %{user: user}} ->
        # Ringback, as acd.exs does: the caller hears something while the queue
        # hunts.
        b2bua_reply(last_uas_req(), 180, "Ringing")
        goto(placing, "INVITE authenticated as #{user}")

      {:auth, :cancelled, _} ->
        scenario_success("caller cancelled the challenged call")

      {:auth, :caller_gone, %{reason: reason}} ->
        scenario_success("caller gave up on the challenge: #{inspect(reason)}")

      {:auth, :timeout, _} ->
        scenario_success("no credentials came back")

      {:auth, :refused, %{attempts: attempts}} ->
        scenario_success("gave up on this sender after #{attempts} refused attempts")
    end
  end

  # The queue hunt as one verb — same arms as acd.exs's `placing` state.
  # WebRTC is presumed on each agent; a 488 walks the offer ladder down to
  # plain SIP without exposing the refusals to the caller.
  state placing do
    Queue.SBB.queue(media: @media, profile: :webrtc_if_supported)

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

  # The call is up: the queue block hands the media plane to this state.
  state connected do
    bridge(args: %{media: @media})

    on_events do
      {:bridge, :caller_hung_up, _} ->
        media_cleanup_ressources()
        scenario_success("call relayed and ended: caller hung up")

      {:bridge, :callee_hung_up, _} ->
        media_cleanup_ressources()
        scenario_success("call relayed and ended: agent hung up")

      {:bridge, :session_expired, %{leg: leg}} ->
        media_cleanup_ressources()
        scenario_success("session timer expired on the #{leg}'s leg")

      {:bridge, :max_duration, _} ->
        media_cleanup_ressources()
        scenario_success("maximum call duration reached")

      {:bridge, :media_lost, %{reason: reason}} ->
        b2bua_send_BYE()
        b2bua_reply(last_uas_req(), 200, "OK")
        media_cleanup_ressources()
        scenario_failure("media plane gone from a live call: #{reason}")

      {:bridge, :interrupted, %{message: message}} ->
        media_cleanup_ressources()
        scenario_failure("bridge interrupted with nothing to do: #{inspect(message)}")
    end
  end

  on_shutdown do
    media_cleanup_ressources()
    scenario_aborted("ACD call stopped gracefully")
  end
end
