defmodule Kelix.Mod.Queue.SBB do
  @moduledoc """
  The service building blocks `queue` publishes.

  A kelixip module publishes two kinds of thing: functions a script calls for a
  **decision**, and blocks a script enters for a **sequence**
  (`docs/design/DESIGN-SBB.md#74-a-kelixip-module-publishes-its-blocks`).
  `Kelix.Mod.Queue.peer/2` is the decision; `queue/1` here is the sequence
  around it — forward to the queue, walk the hunt the queue drives, answer the
  caller on the outcomes that end the call — which `acd.exs` was writing out.

  A script takes it by `use`-ing the module, not this face:

      defmodule MyScript do
        use SIP.Scenario
        use Kelix.Mod.Queue

        uas(:invite)
        config(uses_modules: [:queue])

        state placing do
          Queue.SBB.queue()

          on_events do
            {:queue, :connected, _} -> goto(connected, "an agent took the call")
            {:queue, :exhausted, _} -> scenario_success("no agent took the call")
            ...
          end
        end
      end

  The `Queue.` prefix is what a reader wants — *which module* provides the verb.
  Aliasing `SBB` instead would collide the moment a script uses two modules that
  both publish blocks.

  See `Kelix.Mod.Queue.SBB.Queue` for what the block answers.
  """

  @doc """
  Place the call being served in a queue and walk the hunt the queue drives,
  until an agent answers or the call ends. The queue is the Request-URI's
  user part on the served (ACD) domain — `support@acd.example.com` is the queue
  `support`.

  Options are `sbb_fsm/2`'s, plus these, named plainly at the call site —
  `queue(slug: "support")` — or under `args:`:

    * `:slug` — the queue's slug, defaulting to the Request-URI's user part;
    * `:media` — the media mode of `b2bua_forward/3`, `false` (a signalling
      relay) by default; `{:mediaserver, …}` relays the media through a media
      server, both legs terminating there. The block connects the plane itself
      when the host has not connected one already (the acd-media.exs pattern),
      and releases it on every exit that does not hand a live call over; when
      the call comes up (`:connected`), the plane is the host's to bridge and
      release, like any media script;
    * `:profile` — an offer profile of `SIP.B2bua.Profile` for the attempts the
      queue drives, e.g. `:webrtc_if_supported`: WebRTC presumed on the agent,
      a 488 walking the ladder down to plain SIP (`webrtc-gw.exs` style). Each
      attempt is additionally clamped by the rung member's own `webrtc` flag —
      a member declared `webrtc: false` is offered plain SIP/RTP straight away.
      Only meaningful with `:media` set to a media server: refused otherwise.
  """
  defmacro queue(opts \\ []) do
    quote do
      sbb_fsm(Kelix.Mod.Queue.SBB.Queue, unquote(opts))
    end
  end
end
