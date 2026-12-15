defmodule Kelix.Mod.Queue.SBB.Queue do
  @moduledoc """
  The FSM behind `Kelix.Mod.Queue.SBB.queue/1`: the states of `acd.exs` from the
  forward to the agent's answer, once — `initial_state` (the queue lookup and
  the forward), `hunting` (the hunt the queue drives), `cancelling` and
  `wait_ack`. The reference script's `connected` state stays with the script:
  what the call is once an agent took it is the call flow's business, not the
  queue's.

  The queue is the Request-URI's user part on the served (ACD) domain, unless
  `:slug` says otherwise. The outcomes that end the call are answered here —
  404 unknown queue, 480 nobody logged in and `join_empty` false or `max_wait`
  over, 503 module down, 500 forward failed — so a script never has to remember
  them; what is returned is the verdict for the script to log or bill.

  ## What it returns (namespace `:queue`)

    * `{:queue, :connected, %{}}` — an agent answered 200 and the caller's
      ACK crossed;
    * `{:queue, :exhausted, %{}}` — the hunt is over (`max_wait`, or no agent
      logged in with `join_empty` false); the caller got a 480;
    * `{:queue, :unknown_queue, %{slug: slug}}` — no such queue on this domain;
      the caller got a 404;
    * `{:queue, :empty, %{slug: slug}}` — the queue exists but nobody is logged
      in and `join_empty` is false; the caller got a 480;
    * `{:queue, :unavailable, %{reason: reason}}` — the queue module is down;
      the caller got a 503;
    * `{:queue, :cancelled, %{code: code}}` — the caller cancelled while
      waiting; the target being rung was told (when there was one);
    * `{:queue, :caller_hung_up, %{}}` — the caller sent BYE while waiting;
    * `{:queue, :caller_gone, %{reason: reason}}` — the caller's dialog ended
      while waiting;
    * `{:queue, :failed, %{reason: reason, cause: cause}}` — the forward could
      not be placed; the caller got a 500.
  """

  use SIP.SBB

  @sbb_namespace :queue

  @sbb_args [:slug, :media]

  @sbb_returns [
    connected: "an agent answered 200 and the caller's ACK crossed — %{}",
    exhausted:
      "the hunt is over (max_wait, or no agent logged in and join_empty false); " <>
        "the caller got a 480 — %{}",
    unknown_queue: "no queue of that slug on this domain; the caller got a 404 — %{slug}",
    empty: "the queue exists but nobody is logged in and join_empty is false; 480 sent — %{slug}",
    unavailable: "the queue module did not answer; the caller got a 503 — %{reason}",
    cancelled: "the caller cancelled while waiting — %{code}, the final the attempt ended on",
    caller_hung_up: "the caller sent BYE while waiting — %{}",
    caller_gone: "the caller's dialog ended while waiting — %{reason}",
    failed: "the forward could not be placed; the caller got a 500 — %{reason, cause}"
  ]

  # A backstop, not the protocol timer: the queue's own poll and ring timeout are
  # what actually bound the hunt; this one only catches a sequence that somehow
  # reaches neither.
  @sbb_timeout 300_000

  # The bound on one agent's ring when the queue named none (it always does —
  # `ring_timeout` on the queue — this is only the backstop).
  @default_ring_timeout 20_000

  # The queue lookup and the forward. No on_events: it decides and moves on.
  state initial_state do
    req = last_uas_req()
    slug = sbb_data_get(:slug) || queue_slug(req)

    case Kelix.Mod.Queue.peer(sip_ctx, slug) do
      {:ok, peer} ->
        media = sbb_data_get(:media) || false
        b2bua_forward(req, peer, media)

        if ctx_get(:lasterr) == :ok do
          goto(hunting, "queued on #{slug}")
        else
          b2bua_reply(req, 500, "Server Internal Error")
          sbb_return({:queue, :failed, %{reason: :forward_failed, cause: ctx_get(:lasterr)}})
        end

      {:error, :unknown_queue} ->
        b2bua_reply(req, 404, "Not Found")
        sbb_return({:queue, :unknown_queue, %{slug: slug}})

      # declared, but nobody logged in and join_empty is false
      {:error, :empty} ->
        b2bua_reply(req, 480, "Temporarily Unavailable")
        sbb_return({:queue, :empty, %{slug: slug}})

      {:error, reason} ->
        b2bua_reply(req, 503, "Service Unavailable")
        sbb_return({:queue, :unavailable, %{reason: reason}})
    end
  end

  # The hunt the queue drives. What is specific to a queue is the waiting: the
  # provider answers `{:wait, ms}` while nobody is available — the caller is
  # parked, nothing is dialled — and the block asks again after `ms`. While an
  # agent rings, the `after` is the ring timeout the queue named for this
  # attempt (`b2bua_ring_timeout/0`), and when it expires the hunt is asked
  # for the next target (`b2bua_try_next/0`).
  state hunting do
    on_events do
      # Nobody available: park, and ask again when the queue says.
      {:outbound, {:serial_waiting, ms, _at}} ->
        appdata_set(:wait_ms, ms)
        goto(loop, "parked, asking again in #{ms} ms")

      # An agent is ringing: re-arm the after on the ring timeout it was
      # offered with — hence `goto loop` and not `stay`, which would keep the
      # previous deadline.
      {:outbound, {:serial_attempting, uri, _at}} ->
        appdata_set(:wait_ms, nil)
        goto(loop, "ringing #{uri}")

      {:outbound, {:serial_not_reachable, uri, code, _at}} ->
        stay("#{uri} did not take it (#{inspect(code)})")

      # max_wait over, or no member logged in and join_empty false: the queue
      # is done with this call. `b2bua_reply_on(:caller, …)` because this
      # event's leg is the outbound one — which does not even exist while the
      # hunt is parked — and the answer is the caller's.
      {:outbound, {:serial_exhausted, _at}} ->
        b2bua_reply_on(:caller, last_uas_req(), 480, "Temporarily Unavailable")
        sbb_return({:queue, :exhausted, %{}})

      # 18x from an agent: relayed — the caller already heard the host's
      # provisionals, and relaying a 183 with SDP would pin the call to an agent
      # the hunt has not chosen.
      {:outbound, {code, resp, _trans, _dlg}} when code in 101..199 ->
        b2bua_forward_reply(resp)
        stay("provisional #{code}")

      {:outbound, {200, resp, _trans, _dlg}} ->
        b2bua_forward_reply(resp)
        goto(wait_ack, "an agent took the call")

      # A 487 answers the CANCEL b2bua_try_next/0 sent the ringing branch, and
      # the framework never hunts on a 487 (@never_retry): forward_reply would
      # relay it to the caller and end his INVITE. While the hunt is still on
      # (parked for retry, or another agent ringing) it is NOT the call's
      # answer — the final comes from :serial_exhausted or an agent's 200.
      {:outbound, {487, resp, _trans, _dlg}} ->
        if b2bua_hunting?() do
          stay("487 from the branch we cancelled; the hunt goes on")
        else
          b2bua_forward_reply(resp)
          b2bua_reply_on(:caller, last_uas_req(), 480, "Temporarily Unavailable")
          sbb_return({:queue, :exhausted, %{code: 487}})
        end

      {:outbound, {code, resp, _trans, _dlg}} when code >= 300 ->
        b2bua_forward_reply(resp)

        if b2bua_hunting?() do
          stay("#{code}, the queue tries another agent")
        else
          # The hunt is over: this final IS the answer of the call.
          b2bua_reply_on(:caller, last_uas_req(), 480, "Temporarily Unavailable")
          sbb_return({:queue, :exhausted, %{code: code}})
        end

      # A CANCEL asks, it does not decide (RFC 3261 §16.7): stop the search AND
      # tell the agent still being rung — but while parked on {:wait, ms} there
      # is no outbound leg to relay the CANCEL to.
      {:CANCEL, req, _trans, _dlg} ->
        b2bua_cancel_forward()

        if b2bua_outbound_leg() do
          b2bua_forward(req)
          goto(cancelling, "caller cancelled")
        else
          sbb_return({:queue, :cancelled, %{code: nil}})
        end

      {:BYE, req, _trans, _dlg} ->
        b2bua_cancel_forward()
        b2bua_reply(req, 200, "OK")
        sbb_return({:queue, :caller_hung_up, %{}})

      # The caller's leg is over without the caller having said so. Nobody is
      # left to hunt for, so stop the agent still being rung.
      {:dialog_terminated, _dlg, reason} ->
        b2bua_cancel_forward()
        sbb_return({:queue, :caller_gone, %{reason: reason}})
    after
      # Parked: the poll period the queue asked for. Ringing: the ring timeout
      # it named for this attempt. Either way, when it expires the hunt is
      # asked for the next target.
      (appdata_get(:wait_ms) || b2bua_ring_timeout() || @default_ring_timeout) ->
        b2bua_try_next()
        goto(loop, "asking the queue for a target")
    end
  end

  state cancelling do
    on_events do
      {:outbound, {487, _resp, _trans, _dlg}} ->
        sbb_return({:queue, :cancelled, %{code: 487}})

      {:outbound, {200, _resp, _trans, _dlg}} ->
        b2bua_send_BYE()
        sbb_return({:queue, :cancelled, %{code: 200}})

      {:outbound, {code, _resp, _trans, _dlg}} when code in 100..199 ->
        stay("provisional #{code} after cancel")

      {:outbound, {code, _resp, _trans, _dlg}} when code >= 300 ->
        sbb_return({:queue, :cancelled, %{code: code}})

      {:outbound, {:dialog_terminated, _dlg, _reason}} ->
        sbb_return({:queue, :cancelled, %{code: nil}})

      {:dialog_terminated, _dlg, _reason} ->
        sbb_return({:queue, :cancelled, %{code: nil}})
    after
      32_000 -> sbb_return({:queue, :cancelled, %{code: nil}})
    end
  end

  state wait_ack do
    on_events do
      {:ACK, req, _trans, _dlg} ->
        b2bua_forward(req)
        sbb_return({:queue, :connected, %{}})
    after
      32_000 ->
        b2bua_send_BYE()
        sbb_return({:queue, :failed, %{reason: :no_ack, cause: :timeout}})
    end
  end

  # ── helpers ──────────────────────────────────────────────────────────────────

  # The queue this INVITE is for: the Request-URI's user part on the served
  # (ACD) domain — `support@acd.example.com` is the queue `support`.
  defp queue_slug(req) do
    case Map.get(req, :ruri) do
      %SIP.Uri{userpart: slug} when is_binary(slug) and slug != "" -> slug
      _no_user -> nil
    end
  end
end
