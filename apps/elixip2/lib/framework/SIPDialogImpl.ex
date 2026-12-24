defmodule SIP.DialogImpl do
  @moduledoc """
  SIP module layer implementation. Do not use directy.
  Use the API provided by SIP.Dialog module
  """
  use GenServer
  require Logger
  require SIP.Uri
  import SIP.Msg.Ops
  alias SIP.DialogImpl.KeepAlive
  alias SIP.DialogImpl.SessionTimer

  # The lifetime a SUBSCRIBE dialog is bounded by when the event package that
  # would answer the question is not one this node knows. It is a bound on a
  # process, not a protocol default: the request itself is about to be answered
  # 489, and nothing should be left running for it.
  @default_subscription_expires 3600

  defstruct [
    # SIP message that created this dialog
    msg: nil,
    allows: [],
    # Route set (Record-Route of the dialog-establishing response)
    routeset: [],
    # Remote target URI (Contact of the dialog-establishing response)
    remotetarget: nil,
    # outbound means that dialog was created by an outbound request.
    direction: :outbound,
    # Current transaction
    curtrans: nil,
    # The transactions this dialog owns: `pid => %{req: request, module: module}`.
    #
    # A bare pid list was enough while a transaction only ever ended by saying so.
    # It no longer is: a transaction that CRASHES says nothing, and to hand the
    # application the synthetic 408 it is owed (design §14.4, R1) the dialog must
    # be able to name the request that died with it — `timeout_response/1` reads
    # the Call-ID, CSeq and both identities off it — and to tell a client
    # transaction from a server one, since only the former's failure is the
    # application's business.
    transactions: %{},
    # PID of the transaction that should terminate the dialog
    closing_transaction: nil,
    # PID of the INVITE server transaction that answered 2xx and is still waiting
    # for the ACK. RFC 3261 §17.2.3: the ACK of a 2xx matches no transaction (a
    # proxy re-branches it), so it reaches this layer — the TU — and nothing else.
    # Kept here so we can tell that IST to stop retransmitting the 2xx (§13.3.1.4).
    ist_awaiting_ack: nil,
    # PID of the application
    app: nil,
    # The monitor on that pid (see bind_app/2): an application that dies takes
    # its dialog with it, instead of leaving one that answers nobody.
    app_monitor: nil,
    # Event tag: when set (an atom), every message delivered to the app is
    # wrapped as {tag, msg} — see SIP.Dialog.start_dialog/5 and send_to_app/2.
    # nil (the default) delivers bare messages.
    tag: nil,
    # Forking (kamailio TM model, docs/design/DESIGN-FRAMEWORK.md#55-forking-the-kamailio-tm-model): the initial
    # request may be sent to several targets as several client transactions of
    # THIS dialog — same Call-ID, From tag and CSeq, one fresh Via branch each.
    # `branches` maps each such transaction to the target it went to; `forking`
    # says the hunt is on, which is what keeps the dialog alive when a branch
    # comes back with a non-2xx final (there may be another target to try).
    branches: %{},
    forking: false,
    # The branches we CANCELled: the losers of a fork that has already produced
    # its answer, and whatever was still ringing when a 6xx ended the hunt. What
    # comes back from them is ours to clean up — a 487, or a 2xx that crossed our
    # CANCEL (RFC 3261 §16.7) — and never the application's business.
    fork_losers: MapSet.new(),
    # The best final response withheld while other branches of the same rung were
    # still pending (§16.7 aggregation). `nil` while nothing has been withheld,
    # which is the serial case: one live branch, its final surfaced as it arrives.
    fork_best: nil,
    # Transactions this dialog runs for ITSELF — the BYE that buries a late 2xx.
    # Their responses are dialog-internal and never surface either.
    internal_trans: MapSet.new(),
    state: :initial,
    # If we should output debug logs for this dialog
    debuglog: true,
    expirationtimer: nil,
    dialogtimeout: 0,
    keepalivetimer: nil,
    # Who sends the OPTIONS keepalives on this dialog: :dialog (this layer, the
    # default) or :app (the application drives them and handles the responses).
    # Exactly one owner, decided before the first OPTIONS goes out — with both
    # running, two OPTIONS went out per period and the spare response poisoned the
    # application's mailbox (see SIP.Session.RegisterUAC.process_register_reply/3).
    keepalive_owner: :dialog,
    missedkeepalive: 0,
    # The RFC 4028 session timer in force on this call, `%SIP.DialogImpl.SessionTimer{}`
    # once a 2xx to an INVITE or an UPDATE negotiated one, nil otherwise.
    session_timer: nil,
    # The last session description we sent on this call — what a re-INVITE
    # refresh re-offers, unchanged, to a far end that takes no UPDATE.
    local_sdp: nil,
    # Client transactions started IN PLACE of another — the request sent again
    # after a 422 (RFC 4028 §7.3) — mapped to the transaction the application
    # knows: `new_pid => pid_the_app_holds`. The application correlates on
    # transaction pids (a B2BUA files every relayed request under one), so the
    # retry answers under the old name and an ACK or a CANCEL of the old name
    # reaches the new transaction.
    trans_alias: %{},
    # The subscription this dialog carries (RFC 6665), once one has been
    # negotiated — `SIP.Dialog.set_subscription/2`. Everything below it is what
    # the dialog owes that subscription and nothing else can: its deadline, its
    # refresh, and the final NOTIFY that must go out even when the scenario has
    # forgotten it exists (design decision 4).
    subscription: nil,
    # The lifetime that was GRANTED, in seconds. `%SIP.Subscription{}.expires` is
    # an absolute instant (kamailio's convention); the duration is what a refresh
    # asks for again, and deriving it back from the instant is how a subscription
    # shrinks a little on every refresh.
    subscription_lifetime: 0,
    subscription_refresh_timer: nil,
    # Who re-SUBSCRIBEs: :dialog (this layer, the default) or :app. Exactly one,
    # for the reason `keepalive_owner` exists above.
    refresh_owner: :dialog,
    # Set the moment `{:subscription_terminated, …}` has been delivered. The
    # contract is EXACTLY one per subscription, and there are three ways in here
    # — the deadline, an explicit end, and the dialog dying under it.
    subscription_ended: false,
    cseq: 1,
    cseqin: 1,
    fromtag: nil,
    callid: nil,
    totag: nil,
    destip: nil,
    destport: 0,
    # The AOR of a served domain the far end of this dialog is PROVEN to be —
    # set by the module that proved it, never derived from a header (design
    # docs/design/DESIGN-PRESENCE.md, "Call occupancy"). A stamped INVITE dialog pushes its
    # call state through SIP.Dialog.Events; the fields below are that state.
    remote_aor: nil,
    call_state: :trying,
    end_event: nil,
    created_at: nil,
    confirmed_at: nil
  ]

  defp on_new_transaction(state, req, _transact_id)
       when is_map(req) and req.method in [:ACK, :CANCEL] do
    # Specific case for ACK. Do not create a new transaction for these request
    {:nonewtrans, state}
  end

  defp on_new_transaction(state, req, transact_id) do
    if map_size(state.transactions) < 4 do
      {:ok, add_transaction(state, transact_id, req, uas_module(req))}
    else
      {:toomanytransactions, state}
    end
  end

  # Remember a transaction and what it carries. `nil` is tolerated so the callers
  # that may not have a transaction (a reply on a request the transport routed
  # here directly) need no guard of their own.
  defp add_transaction(state, nil, _req, _module), do: state

  defp add_transaction(state, trans_pid, req, module) when is_pid(trans_pid) do
    %SIP.DialogImpl{
      state
      | transactions: Map.put(state.transactions, trans_pid, %{req: req, module: module})
    }
  end

  # Which state machine runs a transaction, derived from the method and the side
  # we are on. Both are known at the point every transaction is recorded, and
  # keeping them out of the state is what lets `client_transaction?/1` stay a
  # single test rather than a role flag to keep in sync.
  defp uac_module(req), do: if(req.method == :INVITE, do: SIP.ICT, else: SIP.NICT)
  defp uas_module(req), do: if(req.method == :INVITE, do: SIP.IST, else: SIP.NIST)

  defp client_transaction?(module), do: module in [SIP.ICT, SIP.NICT]

  defp allows(:REGISTER) do
    [:REGISTER, :OPTIONS]
  end

  defp allows(:INVITE) do
    # :NOTIFY — implicit subscription of a REFER (RFC 3515).
    # :OPTIONS — in-dialog keepalive.
    [:BYE, :UPDATE, :ACK, :MESSAGE, :INFO, :INVITE, :REFER, :NOTIFY, :OPTIONS]
  end

  # Outbound only: an OPTIONS *we* send out of dialog still gets a dialog to carry
  # its transaction (SIP.Session.RegisterUAC.send_options/2 relies on it). An
  # *inbound* out-of-dialog OPTIONS no longer creates one — it is answered straight
  # from SIP.Dialog.process_incoming_request/3, since OPTIONS is not dialog-forming
  # (RFC 3261 §12.1) and one process per liveness ping is a leak.
  defp allows(:OPTIONS) do
    [:OPTIONS]
  end

  defp allows(prezreq) when prezreq in [:PUBLISH, :SUBSCRIBE, :NOTIFY, :MESSAGE] do
    [:PUBLISH, :SUBSCRIBE, :NOTIFY, :MESSAGE]
  end

  defp set_tag(req, h, tag) when is_req(req) and h in [:from, :to] do
    uri = Map.get(req, h)

    uri =
      if is_binary(uri) do
        {:ok, puri} = SIP.Uri.parse(uri)
        puri
      else
        uri
      end

    # A tag is a header field parameter (`to-param`, RFC 3261 §25.1), never part
    # of the address — inside the angle brackets it would travel as a URI
    # parameter and the far end would match no dialog.
    Map.put(req, h, SIP.Uri.set_header_param(uri, "tag", tag))
  end

  # Apply fromtag, totag, callid and CSeq
  # Todo : fix route, request URI ...
  defp fix_outbound_request(state, req, is_initial \\ false) when is_req(req) do
    newreq =
      Map.put(req, :cseq, [state.cseq, req.method])
      |> Map.put(:callid, state.callid)

    # True in-dialog requests (everything but the very first one) must be
    # addressed to the remote party: the To URI of the original request plus the
    # remote tag, sent to the remote target through the dialog route set
    # (RFC 3261 §12.2.1.1). Before a dialog-establishing response arrives, the
    # remote tag/target/route set are still unknown, so a request sent then (e.g.
    # an INVITE resubmitted after a 401/407 challenge) goes out unchanged.
    #
    # REGISTER and OPTIONS are NOT dialog-forming (RFC 3261 §10, §11): a REGISTER
    # refresh / OPTIONS keepalive reuses the registration's Call-ID + From-tag and
    # bumps the CSeq, but it keeps its own Request-URI (the registrar) and carries
    # NO To-tag. Re-targeting them would (wrongly) point the refresh at the
    # returned Contact binding and add a To-tag, which the registrar then sees as a
    # different dialog.
    newreq =
      if not is_initial and req.method not in [:OPTIONS, :REGISTER] do
        newreq
        |> address_in_dialog(state)
        |> add_route_set(state)
      else
        set_tag(newreq, :from, state.fromtag)
      end

    # Increment cseq for outbound and store modified request
    msg = if state.msg == nil, do: newreq, else: state.msg
    newstate = %SIP.DialogImpl{state | cseq: state.cseq + 1, msg: msg}
    {newstate, newreq}
  end

  @doc false
  # Address a request WE originate inside the dialog (RFC 3261 §12.2.1.1): local
  # identity in From with the local tag, remote identity in To with the remote
  # tag, sent to the remote target.
  #
  # Which side is "local" depends on who created the dialog. On an OUTBOUND
  # dialog we are the original From and `fromtag` is ours; on an INBOUND one we
  # are the original To and `totag` is ours — the roles swap wholesale. Getting
  # this wrong is not cosmetic: a BYE that names the callee in both From and To
  # matches no dialog at the far end. Public only as a test seam.
  def address_in_dialog(req, %SIP.DialogImpl{direction: :inbound, msg: msg} = state)
      when not is_nil(msg) do
    %{req | from: msg.to, to: msg.from, ruri: state.remotetarget || req.ruri}
    |> set_tag(:from, state.totag)
    |> set_tag(:to, state.fromtag)
  end

  def address_in_dialog(req, state) do
    # BOTH ends come from the dialog, exactly as in the inbound clause above.
    # Taking the From from the request as given was an asymmetry, not a
    # shorthand: RFC 3261 §12.2.1.1 fixes the From of an in-dialog request to the
    # dialog's local URI, so there is nothing for a caller to decide — and a
    # caller with no identity to offer (a UAS instance, a B2BUA leg: their
    # identity lives in the dialog, not in a context) passed the placeholder URI
    # that `SIP.Session.CallInDialog` builds. That From has no domain, serializes
    # to nothing, and takes the whole message down in SIPMsg.serialize_one_header/2.
    {from_uri, to_uri} =
      if state.msg, do: {state.msg.from, state.msg.to}, else: {req.from, req.to}

    %{req | from: from_uri, to: to_uri, ruri: state.remotetarget || req.ruri}
    |> set_tag(:from, state.fromtag)
    |> set_remote_totag(state)
  end

  @doc false
  # Add the dialog route set (RFC 3261 §12.2.1.1) to in-dialog requests. A single
  # Record-Route is stored as a binary; a proxy chain (several Record-Route
  # headers, e.g. kamailio + the WebRTC gateway) is stored as a list. Both must
  # be copied verbatim onto the request — same value the transaction puts on the
  # ACK — otherwise the request (BYE, re-INVITE…) bypasses the proxies and never
  # reaches the far end. Public only as a test seam.
  def add_route_set(req, %SIP.DialogImpl{routeset: rs}) when is_binary(rs) and rs != "" do
    Map.put(req, :route, rs)
  end

  def add_route_set(req, %SIP.DialogImpl{routeset: rs}) when is_list(rs) and rs != [] do
    Map.put(req, :route, rs)
  end

  def add_route_set(req, _state), do: req

  defp set_remote_totag(req, %SIP.DialogImpl{totag: totag}) when is_binary(totag) do
    set_tag(req, :to, totag)
  end

  defp set_remote_totag(req, _state), do: req

  # A dialog hangs up once. `closing_transaction` is set when a BYE goes out OR
  # comes in (check_closing_transaction/3, both paths), so this catches every
  # second hangup whatever its origin — the capture of 2026-08-14 shows the two
  # that motivated it: a relayed BYE followed 48 ms later by the B2BUA teardown's
  # own, which the callee could only 481. Callers treat :already_closing as
  # success: what they wanted — this dialog ending — is already under way.
  def send_in_dialog_request(state = %SIP.DialogImpl{}, req)
      when req.method == :BYE and
             (state.closing_transaction != nil or state.state == :terminated) do
    Logger.debug(
      dialogpid: "#{inspect(self())}",
      module: __MODULE__,
      message: "BYE not sent: the dialog is already closing"
    )

    {:already_closing, state}
  end

  def send_in_dialog_request(state = %SIP.DialogImpl{}, req) do
    if req.method in state.allows do
      if map_size(state.transactions) < 4 do
        req = SessionTimer.decorate_request(state, req)
        {state, req} = fix_outbound_request(state, req)
        state = SessionTimer.note_local_sdp(state, offer_sdp(req))

        # Copy transport parameters from the request that opened the dialog into the RURI to reuse them
        o_ruri = state.msg.ruri

        ruri = %SIP.Uri{
          req.ruri
          | destip: o_ruri.destip,
            destport: o_ruri.destport,
            destproto: o_ruri.destproto,
            tp_module: o_ruri.tp_module,
            tp_pid: o_ruri.tp_pid,
            tls_identity: o_ruri.tls_identity,
            tls_identity_source: o_ruri.tls_identity_source,
            contact_host: o_ruri.contact_host
        }

        req = %{req | ruri: ruri}
        # Create an UAC transaction to send the request out
        case SIP.Transac.start_uac_transaction(req, 15) do
          # Failed to send the message or create the transaction
          {code, nil} ->
            {code, state}

          # A bare atom — no transport could be found or started for this request
          # (`:no_transport_available`). It matched neither clause below, so it
          # raised a CaseClause inside the dialog, which R3 makes reachable far
          # more often: every in-dialog request sent over a transport that has
          # since died lands here first.
          code when is_atom(code) ->
            Logger.warning(
              dialogpid: "#{inspect(self())}",
              module: __MODULE__,
              message: "Cannot send #{req.method}: #{code}"
            )

            {code, state}

          # The transaction refused to start, e.g. a request it could not
          # serialize. That request is lost; the dialog is not.
          {:error, reason} ->
            Logger.error(
              dialogpid: "#{inspect(self())}",
              module: __MODULE__,
              message: "Cannot send #{req.method}: #{inspect(reason)}"
            )

            {{:error, reason}, state}

          {:ok, transaction_pid, modmsg} ->
            # Add the transaction in the transaction list
            newstate = add_transaction(state, transaction_pid, modmsg, uac_module(modmsg))

            # Handle expiration timer and closing transaction
            {:ok, newstate} =
              arm_expiration_timer(newstate, req)
              |> check_closing_transaction(req, transaction_pid)

            # RFC 3261 §15.1.1: the session is over as soon as the BYE is handed
            # to its transaction. The call state says so now, not when the answer
            # comes back — a far end slow to answer the BYE is not still on a call.
            newstate =
              if req.method == :BYE,
                do:
                  newstate
                  |> SIP.Dialog.Events.ended(:local_bye)
                  |> SIP.Dialog.Events.transition(:terminated),
                else: newstate

            # Surface the client transaction pid to the caller (see SIP.Dialog.new_request/2).
            {{:ok, transaction_pid}, newstate}
        end
      else
        # Cannot open too many transaction for dialog
        Logger.warning(
          dialogpid: self(),
          module: __MODULE__,
          message: "Too many open transaction for this dialog. Dropping request #{req.method}"
        )

        {:toomanytransactions, state}
      end
    else
      # Not allowed
      Logger.debug(
        dialogpid: self(),
        module: __MODULE__,
        message: "Method #{req.method} not allowed in this dialog"
      )

      {:methodnotallowed, state}
    end
  end

  # The rest of a PARALLEL rung (`fork: [uri, …]`), armed from inside init/1.
  #
  # It cannot be left to the application: between the dialog starting and the
  # application's `fork_branch/2` call, the first branch's own response may
  # already have arrived and been surfaced — a rung whose siblings do not exist
  # yet is a rung whose first failure looks final. init/1 runs before any message
  # is handled, so arming here is the only placement that closes that window.
  #
  # Each branch is announced, since the application correlates on transaction pids.
  defp arm_initial_rung(state, targets) when is_list(targets) do
    Enum.reduce(targets, state, fn target, st ->
      case arm_branch(st, target) do
        {{:ok, trans_pid}, st} ->
          send_to_app(st, {:onnewbranch, :ok, trans_pid})
          st

        {{:error, reason}, st} ->
          send_to_app(st, {:onnewbranch, :error, reason})
          st
      end
    end)
  end

  defp arm_initial_rung(state, _forking), do: state

  # One more branch of the initial request, toward `target`. Backs
  # `handle_call({:fork_branch, …})`; see SIP.Dialog.fork_branch/2 for the why.
  #
  # `fork_best` is cleared here: arming a branch opens a new rung, and the finals
  # withheld while the previous one was running have been surfaced already (the
  # rung ended, which is what let the application ask for this one).
  defp arm_branch(state = %SIP.DialogImpl{}, target, headers \\ %{}) do
    req = %{state.msg | ruri: target}
    req = if headers == %{}, do: req, else: SIP.Msg.Ops.update_sip_msg(req, headers)

    case SIP.Transac.start_uac_transaction(req, state.dialogtimeout) do
      {:ok, trans_pid, modmsg} ->
        newstate =
          %SIP.DialogImpl{
            state
            | forking: true,
              fork_best: nil,
              branches: Map.put(state.branches, trans_pid, target)
          }
          |> add_transaction(trans_pid, modmsg, uac_module(modmsg))

        {{:ok, trans_pid}, newstate}

      {code, _extra} ->
        Logger.warning(
          dialogpid: "#{inspect(self())}",
          module: __MODULE__,
          message: "Failed to start a fork branch toward #{target}: #{inspect(code)}"
        )

        {{:error, code}, state}

      err ->
        {{:error, err}, state}
    end
  end

  # Headers carried by THIS branch only, never written back into `state.msg`: an
  # answer to one target's challenge means nothing to the next target, which
  # has its own realm and its own nonce.
  defp branch_headers(opts) do
    case Keyword.get(opts, :authorization) do
      {header, params} when header in [:authorization, :proxyauthorization] ->
        %{header => params}

      nil ->
        %{}
    end
  end

  # A branch set asked with a REPLACEMENT BODY (the offer-profile fallback of
  # DESIGN-FRAMEWORK.md): re-stamp the stored initial request, which is the
  # template `arm_branch/2` composes every branch from, and move the CSeq on.
  #
  # The CSeq is what makes this more than a body swap. Branches share a CSeq
  # because they are one request asked of several places; two different bodies
  # under one CSeq are two different requests, and the second is a merged request
  # under RFC 3261 §8.2.2.2 — answered 482 Loop Detected by any UAS whose server
  # transaction is still alive, which after a just-ACKed refusal it is (timer I).
  #
  # `state.msg` is also what the BYE and the transport-failure paths read, so
  # re-stamping it — rather than passing a body down to arm_branch/2 — is what
  # keeps the dialog's idea of its own request true.
  #
  # An authenticated resubmission (`:authorization`) moves the CSeq on too, and for
  # the same reason: RFC 3261 §22.2 makes it a new request, not a retransmission.
  defp restamp_initial_request(state, opts) do
    body = Keyword.get(opts, :body)

    if is_nil(body) and is_nil(Keyword.get(opts, :authorization)) do
      state
    else
      [_seqno, method] = state.msg.cseq
      msg = Map.put(state.msg, :cseq, [state.cseq, method])

      msg =
        if is_nil(body),
          do: msg,
          else: SIP.Msg.Ops.update_sip_msg(msg, {:body, normalize_body(body)})

      %SIP.DialogImpl{state | msg: msg, cseq: state.cseq + 1}
    end
  end

  # A replacement body is given as an SDP string (the ordinary case) or as the
  # body list the message layer stores.
  defp normalize_body(sdp) when is_binary(sdp),
    do: [%{contenttype: "application/sdp", data: sdp}]

  defp normalize_body(body) when is_list(body), do: body

  defp arm_rung(state, target, headers) do
    cond do
      is_list(target) ->
        {results, state} =
          Enum.map_reduce(target, state, fn t, st -> arm_branch(st, t, headers) end)

        case Enum.split_with(results, &match?({:ok, _}, &1)) do
          {[], [{:error, reason} | _]} -> {:reply, {:error, reason}, state}
          {armed, _failed} -> {:reply, {:ok, Enum.map(armed, fn {:ok, pid} -> pid end)}, state}
        end

      true ->
        {ret, state} = arm_branch(state, target, headers)
        {:reply, ret, state}
    end
  end

  # --------------------------- General expiration timer -------------------------
  def arm_expiration_timer(state = %SIP.DialogImpl{}, req) when req.method == :INVITE do
    expire =
      case Map.get(req, "Session-Expire", 1800) do
        1800 -> 1800
        exp -> String.to_integer(exp)
      end

    state = cancel_expiration_timer(state)

    %SIP.DialogImpl{
      state
      | expirationtimer: :erlang.start_timer(expire * 1000, self(), :inviterefresh)
    }
  end

  @doc """
  Arm the lifetime of a REGISTER dialog, in both directions: it lives as long as the
  registration it carries, and every REGISTER flowing through it re-arms the timer.
  When the lifetime lapses with no refresh, the dialog terminates
  (`:registerexpire`); an explicit expiry of 0 is an un-registration and tears it
  down right away (`:unregister`).

  Sending the refreshes is **not** this layer's job — the session layer arms
  `:register_refresh` at half the granted lifetime and the application re-sends
  (and re-authenticates) the REGISTER. This timer is the safety net behind it.

  The periodic OPTIONS keepalive (NAT / connection liveness) *is* this layer's,
  armed separately by `SIP.Dialog.start_options_keepalive/1`.
  """
  def arm_expiration_timer(state = %SIP.DialogImpl{}, req) when req.method == :REGISTER do
    requested = SIP.Msg.Ops.requested_expires(req)

    {expire, timeratom} =
      case requested do
        0 ->
          {1, :unregister}

        # Both directions arm the same thing: the dialog lives as long as the
        # registration it carries, and every REGISTER that flows through it (an
        # inbound refresh, or one we send out) re-arms it. When the lifetime lapses
        # with no refresh, the dialog terminates.
        #
        # Outbound used to arm a `:registerrefresh` timer at half the lifetime whose
        # handler was a `# TODO send refresher` no-op — a timer that fired, logged
        # "Sending REFRESH register" and did nothing. Sending the refresh is the
        # session layer's job (`process_register_reply/3` arms `:register_refresh` at
        # half the *granted* lifetime and hands it to the scenario, which
        # re-authenticates it — credentials live in %SIP.Context{}, not here). What
        # this layer owes is the safety net: expire if that refresh never comes. At
        # half the lifetime it would race the refresh it is meant to catch, so it
        # runs for the full lifetime — the moment the binding actually lapses.
        exp ->
          {exp, :registerexpire}
      end

    # Say which lifetime was read and from where. A registration that quietly
    # evaporates is otherwise indistinguishable from one the peer never asked to
    # keep, and the two have opposite fixes.
    # `charlists: :as_lists` or the per-contact list is unreadable: a single 60 s
    # binding inspects as ~c"<" (60 is the codepoint of "<"), which is precisely
    # what this log exists to make obvious.
    Logger.debug(
      dialogpid: "#{inspect(self())}",
      module: __MODULE__,
      message:
        "REGISTER lifetime #{requested}s (per-contact: " <>
          "#{inspect(SIP.Msg.Ops.contact_lifetimes(req), charlists: :as_lists)}, " <>
          "Expires header: #{inspect(SIP.Msg.Ops.expires_header(req))}) " <>
          "-> #{timeratom} in #{expire}s"
    )

    state = cancel_expiration_timer(state)

    %SIP.DialogImpl{
      state
      | expirationtimer: :erlang.start_timer(expire * 1000, self(), timeratom)
    }
  end

  # Arm the lifetime of a SUBSCRIBE dialog: it lives exactly as long as the
  # subscription it carries, and not the 600 s every SUBSCRIBE, PUBLISH and
  # REGISTER used to be given alike.
  #
  # Twice, and the second time is the one that matters. The REQUEST says what the
  # watcher asks for, and that is what this arms — the dialog must not outlive a
  # SUBSCRIBE nobody ever answers. What the notifier GRANTS may be shorter, and
  # `SIP.Dialog.set_subscription/2` re-arms on that value the moment it is known.
  #
  # The lifetime is read by `SIP.Msg.Ops.subscription_expires/2` — a SECOND expiry
  # reading, deliberately not `requested_expires/2`: a SUBSCRIBE carries no Contact
  # `expires` parameter and its default belongs to the event package (RFC 6665
  # §4.4.1), not to RFC 3261 §20.19. When the package is not one this node knows
  # the default is the framework's, because the dialog still has to be bounded; the
  # 489 that request is about to get is the notifier's to send, not this timer's.
  def arm_expiration_timer(state = %SIP.DialogImpl{}, req) when req.method == :SUBSCRIBE do
    expire = SIP.Msg.Ops.subscription_expires(req, package_default_expires(req))

    Logger.debug(
      dialogpid: "#{inspect(self())}",
      module: __MODULE__,
      message:
        "SUBSCRIBE lifetime #{expire}s (Event: #{inspect(SIP.Msg.Ops.event_package(req))}) " <>
          "-> subscribeexpire"
    )

    arm_subscription_deadline(state, expire)
  end

  # A PUBLISH is one transaction (RFC 3903) and its dialog has no reason to
  # outlive it: the entity-tag lifecycle is the collection's state, not this
  # process's (plan decision 5). 64*T1 is what the server transaction under it
  # lives; past that there is nothing left to answer.
  def arm_expiration_timer(state = %SIP.DialogImpl{}, req) when req.method == :PUBLISH do
    state = cancel_expiration_timer(state)

    %SIP.DialogImpl{
      state
      | expirationtimer: :erlang.start_timer(32_000, self(), :publishexpire)
    }
  end

  # An inbound OPTIONS dialog exists only because the application serves the
  # OPTIONS itself (SIP.Session.Options, `:dispatch`). It lives as long as the NIST
  # under it, rearmed by every OPTIONS on it, so a sender reusing its Call-ID keeps
  # reaching the same instance. Outbound OPTIONS dialogs are not concerned, nor an
  # OPTIONS keepalive we send on a call: the dialog must have been CREATED by one.
  def arm_expiration_timer(
        state = %SIP.DialogImpl{direction: :inbound, msg: %{method: :OPTIONS}},
        req
      )
      when req.method == :OPTIONS do
    state = cancel_expiration_timer(state)

    %SIP.DialogImpl{
      state
      | expirationtimer: :erlang.start_timer(32_000, self(), :optionsexpire)
    }
  end

  # Default, do nothing
  def arm_expiration_timer(state = %SIP.DialogImpl{}, _req) do
    state
  end

  # The lifetime the event package gives a SUBSCRIBE that asks for none. Asked of
  # the package, never written down here (design, *An event package is a
  # behaviour*): a table of defaults on this side of the wire is a copy, and a
  # copy drifts.
  defp package_default_expires(req) do
    with {name, _id} <- SIP.Msg.Ops.event_package(req),
         {:ok, package} <- SIP.EventPackage.lookup(name) do
      package.default_expires()
    else
      _unknown_package -> @default_subscription_expires
    end
  end

  # `Expires: 0` is an un-subscribe (RFC 6665 §4.4.4), not a lifetime that is too
  # brief — the same distinction a rebinding REGISTER carrying `;expires=0` taught
  # the registrar. One second, so the 2xx and the final NOTIFY leave in that order.
  defp arm_subscription_deadline(state, expire) do
    state = cancel_expiration_timer(state)
    delay = if expire == 0, do: 1, else: expire

    %SIP.DialogImpl{
      state
      | expirationtimer: :erlang.start_timer(delay * 1000, self(), :subscribeexpire)
    }
  end

  # The lifetime a REGISTER asks for is read by SIP.Msg.Ops.requested_expires/2 —
  # the framework's single implementation of the RFC 3261 §10.2.4 precedence (see
  # CLAUDE.md, Message Layer). The dialog only decides what to do with it: follow
  # the longest-lived binding, and treat 0 as an un-registration.

  # A 3xx response may carry several Contact targets; make them loggable.
  defp contacts_to_string(contact) do
    contact |> List.wrap() |> Enum.map_join(", ", &to_string/1)
  end

  # The refresh is the watcher's alone: a notifier does not refresh anything, it
  # waits to be asked again. Half the granted lifetime, so one lost SUBSCRIBE has
  # a second chance before the far end forgets us — the same margin the REGISTER
  # refresh uses, and for the same reason.
  defp arm_subscription_refresh(state = %SIP.DialogImpl{direction: :outbound}, granted)
       when granted > 0 do
    state = cancel_refresh_timer(state)

    if state.refresh_owner == :dialog do
      delay = max(div(granted, 2), 1)

      %SIP.DialogImpl{
        state
        | subscription_refresh_timer: :erlang.start_timer(delay * 1000, self(), :subscriberefresh)
      }
    else
      state
    end
  end

  defp arm_subscription_refresh(state, _granted), do: cancel_refresh_timer(state)

  defp cancel_refresh_timer(state = %SIP.DialogImpl{subscription_refresh_timer: nil}), do: state

  defp cancel_refresh_timer(state) do
    :erlang.cancel_timer(state.subscription_refresh_timer)
    %SIP.DialogImpl{state | subscription_refresh_timer: nil}
  end

  # The three steps of a subscription ending, in one place because "exactly one
  # final NOTIFY and exactly one termination event" is a promise about this
  # function and not about the discipline of its three callers — the deadline, an
  # explicit `end_subscription/2`, and a terminated NOTIFY off the wire.
  defp finish_subscription(state, reason) do
    state
    |> send_final_notify(reason)
    |> notify_subscription_end(reason)
    |> cancel_refresh_timer()
    |> cancel_expiration_timer()
  end

  # What a dialog does once its subscription has ended, and it is not the same on
  # the two sides.
  #
  # A NOTIFIER has just put the final NOTIFY on the wire, and `terminate/2` takes
  # this dialog's client transactions down with it — so stopping now leaves that
  # NOTIFY with exactly one chance on UDP. One lost datagram would then leak the
  # subscription on the watcher's side, which is the failure decision 4 exists to
  # prevent. It lingers for 64*T1 instead, the lifetime of the NICT carrying it,
  # and the transaction retransmits until the 200 comes back.
  #
  # A WATCHER has nothing left to send and must NOT linger: `SIP.Session.send_sip_request/3`
  # recreates a dialog for a standalone method only when the previous one is dead,
  # so a watcher re-subscribing during the linger would send its new SUBSCRIBE
  # *inside* the subscription that has just ended.
  defp close_after_subscription(state = %SIP.DialogImpl{direction: :inbound}) do
    {:noreply,
     %SIP.DialogImpl{
       state
       | expirationtimer: :erlang.start_timer(32_000, self(), :subscription_linger)
     }}
  end

  defp close_after_subscription(state), do: {:stop, :normal, state}

  # Only a notifier sends it: on the watcher's side the final NOTIFY is what
  # brought us here, and answering it with another one would be nonsense.
  defp send_final_notify(state = %SIP.DialogImpl{direction: :inbound, subscription: sub}, reason)
       when not is_nil(sub) do
    req =
      notify_request(
        state,
        SIP.Msg.Ops.subscription_state_value(:terminated, reason: reason),
        nil,
        nil
      )

    {rc, state} = send_in_dialog_request(state, req)
    mark_internal(state, rc)
  end

  defp send_final_notify(state, _reason), do: state

  defp notify_subscription_end(state, reason) do
    case {Map.get(state, :subscription), Map.get(state, :subscription_ended)} do
      {%SIP.Subscription{} = sub, false} ->
        send_to_app(state, {:subscription_terminated, sub.ref, reason})

        %SIP.DialogImpl{
          state
          | subscription: %{
              SIP.Subscription.put_status(sub, :terminated)
              | reason: to_string(reason)
            },
            subscription_ended: true
        }

      _already_said_or_never_had_one ->
        state
    end
  end

  # The reason a terminated NOTIFY states, as an atom the application can match
  # on. An extension reason nobody here knows stays a binary rather than growing
  # the atom table with a value read off the network.
  @notify_reasons ~w(deactivated probation rejected timeout giveup noresource invariant)
  defp notify_reason(params) do
    case Map.get(params, "reason") do
      reason when reason in @notify_reasons -> String.to_existing_atom(reason)
      nil -> :timeout
      other -> other
    end
  end

  # A NOTIFY this dialog originates. Everything that identifies it is dialog
  # state, which is why it is composed here and not in a scenario:
  # `address_in_dialog/2` fills both identities, their tags and the remote target,
  # and `SIP.NICT` stamps the Contact of the transport actually used.
  defp notify_request(state, substate, body, content_type) do
    sub = state.subscription
    uri = %SIP.Uri{userpart: nil, domain: nil}

    req = %{
      "Max-Forwards" => "70",
      method: :NOTIFY,
      ruri: uri,
      from: uri,
      to: uri,
      event: SIP.Msg.Ops.event_value(sub.event, sub.event_id),
      subscriptionstate: substate,
      useragent: Application.get_env(:elixip2, :useragent, "Elixipp/0.1"),
      callid: nil,
      contentlength: 0
    }

    req = put_eventlist(req, sub)

    case body do
      nil -> req
      "" -> req
      _ -> put_notify_body(req, sub, body, content_type)
    end
  end

  # RFC 4662 §3.2: the NOTIFYs of a list subscription carry `Require: eventlist`.
  # Stamped from the subscription rather than passed down by whoever composed the
  # body: the dialog is the one place that knows, for every NOTIFY it sends —
  # including the final one — which subscription it belongs to.
  defp put_eventlist(req, %SIP.Subscription{list_uri: nil}), do: req
  defp put_eventlist(req, %SIP.Subscription{}), do: Map.put(req, "Require", "eventlist")
  defp put_eventlist(req, _no_subscription), do: req

  # The body, compressed when the watcher said it could read `deflate` and the
  # body is large enough for it to matter. `Content-Encoding` applies to the whole
  # body, the MIME composition included, so a multipart is serialized first and
  # compressed as one — the Content-Type still names the subtype and the boundary.
  defp put_notify_body(req, sub, body, content_type) do
    req = Map.put(req, :contenttype, content_type)

    case SIP.Msg.BodyCoding.encode(SIPMsg.body_octets(body), encoding_of(sub)) do
      {:ok, compressed} ->
        req
        |> SIP.Msg.Ops.update_sip_msg({:body, compressed})
        |> Map.put(:contenttype, content_type)
        |> Map.put("Content-Encoding", encoding_of(sub))

      # The type is stamped AFTER the body: `update_sip_msg/2` names a bare
      # binary `application/sdp`, which is what a NOTIFY carrying PIDF used to
      # announce itself as.
      :as_is ->
        req
        |> SIP.Msg.Ops.update_sip_msg({:body, body})
        |> Map.put(:contenttype, content_type)
    end
  end

  defp encoding_of(%SIP.Subscription{body_encoding: coding}), do: coding
  defp encoding_of(_no_subscription), do: nil

  # The refresh SUBSCRIBE: the same subscription, asked for again. The lifetime is
  # the one that was GRANTED, kept as a duration — derived back from the absolute
  # `expires` it would shrink by half on every refresh.
  defp subscribe_refresh_request(state) do
    sub = state.subscription
    uri = %SIP.Uri{userpart: nil, domain: nil}

    req = %{
      "Max-Forwards" => "70",
      method: :SUBSCRIBE,
      ruri: uri,
      from: uri,
      to: uri,
      event: SIP.Msg.Ops.event_value(sub.event, sub.event_id),
      expires: state.subscription_lifetime,
      useragent: Application.get_env(:elixip2, :useragent, "Elixipp/0.1"),
      callid: nil,
      contentlength: 0
    }

    case Map.get(state.msg, :accept) do
      nil -> req
      accept -> Map.put(req, :accept, accept)
    end
  end

  # A NOTIFY we sent is ours: its 2xx answers a request the application never made
  # and never has to read, exactly like the BYE that buries a late 2xx.
  defp mark_internal(state, {:ok, trans_pid}) when is_pid(trans_pid) do
    %SIP.DialogImpl{state | internal_trans: MapSet.put(state.internal_trans, trans_pid)}
  end

  defp mark_internal(state, _rc), do: state

  defp normalize_send({:ok, _trans_pid}), do: :ok
  defp normalize_send(rc), do: {:error, rc}

  # The first NOTIFY of a subscription may be the first message that ever names
  # the far end (see the NOTIFY clause of handle_cast/2). Only an outbound dialog
  # still missing its remote tag adopts one: an inbound dialog minted its own at
  # creation, and a dialog that already has one is established.
  defp adopt_notify_tag(state = %SIP.DialogImpl{direction: :outbound, totag: nil}, msg) do
    case SIP.Uri.get_uri_param(msg.from, "tag") do
      {:ok, fromtag} when is_binary(fromtag) -> add_totag(state, fromtag)
      _no_tag -> state
    end
  end

  defp adopt_notify_tag(state, _msg), do: state

  # `active_watchers` carries the Contact and the route set as text; so do we, so
  # nothing converts between the struct and the row.
  defp contact_string(nil), do: nil
  defp contact_string(%SIP.Uri{} = uri), do: to_string(uri)
  defp contact_string([first | _]), do: contact_string(first)
  defp contact_string(other) when is_binary(other), do: other
  defp contact_string(_other), do: nil

  defp route_set_string([]), do: nil
  defp route_set_string(rs) when is_binary(rs), do: rs
  defp route_set_string(rs) when is_list(rs), do: Enum.join(rs, ",")
  defp route_set_string(_rs), do: nil

  # kamailio's `socket_info` names the local socket a subscription is served on
  # (\"udp:192.0.2.1:5060\"). Ours is the transport the dialog-creating request
  # arrived on or went out through, which is the same fact under the same name.
  defp socket_info(%SIP.DialogImpl{
         msg: %{ruri: %SIP.Uri{tp_module: tmod, destip: ip, destport: port}}
       })
       when not is_nil(tmod) do
    proto = String.downcase(apply(tmod, :transport_str, []))

    case SIP.NetUtils.ip2string(ip) do
      {:error, _} -> proto
      ipstr -> proto <> ":" <> ipstr <> ":" <> to_string(port)
    end
  end

  defp socket_info(_state), do: nil

  @doc "Cancels the dialog expiration timer"
  def cancel_expiration_timer(state = %SIP.DialogImpl{}) do
    if state.expirationtimer != nil do
      :erlang.cancel_timer(state.expirationtimer)
      %SIP.DialogImpl{state | expirationtimer: nil}
    else
      state
    end
  end

  # -------- GenServer callbacks --------------------

  # Deliver a message to the bound application process, wrapped in the dialog's
  # event tag when one was set at creation ({tag, msg} — how a B2BUA leg's
  # events are told apart, design docs/design/DESIGN-FRAMEWORK.md#52-telling-the-legs-apart). Untagged
  # dialogs (the default) deliver the bare message: existing apps are untouched.
  defp send_to_app(state, msg) do
    if is_pid(state.app), do: send(state.app, wrap_tag(state.tag, msg))
    :ok
  end

  # Bind the application process to this dialog, and watch it.
  #
  # A dialog is created FOR an application and delivers everything it receives to
  # it; one whose application has died has nobody to answer for the call. It kept
  # running all the same: in-dialog requests piled up on it.
  #
  # The monitor is the dialog's own net, and it does not replace the application's
  # teardown: a scenario that ends normally hangs its legs up itself, and this is
  # what answers for one that cannot. What a `:DOWN` then does is the same thing
  # `answer_nobody_awaits/2` already does for a 2xx nobody is left to ACK — hang
  # up if there is a session, stop in any case (see `handle_info({:DOWN, …})`).
  defp bind_app(state, app_pid) when is_pid(app_pid) do
    SIP.Scenario.SipTrace.bind(self(), app_pid, state.tag)
    %SIP.DialogImpl{state | app: app_pid, app_monitor: Process.monitor(app_pid)}
  end

  defp bind_app(state, _app_pid), do: state

  # A response has no R-URI to carry the name in — reply_to_request/5 keeps only
  # the headers that identify the transaction — so the dialog hands it over as a
  # non-serialized field, which SIP.Transport.add_contact_header/3 reads.
  defp with_contact_host(fields, %SIP.DialogImpl{msg: %{ruri: %SIP.Uri{contact_host: host}}})
       when is_binary(host) and host != "" do
    case fields do
      %{} -> Map.put(fields, :contact_host, host)
      _ -> (fields || []) ++ [contact_host: host]
    end
  end

  defp with_contact_host(fields, _state), do: fields

  defp invite_dialog?(%SIP.DialogImpl{msg: %{method: :INVITE}}), do: true
  defp invite_dialog?(_state), do: false

  defp active_notifier_subscription?(%SIP.DialogImpl{
         direction: :inbound,
         subscription: %SIP.Subscription{},
         subscription_ended: false
       }),
       do: true

  defp active_notifier_subscription?(_state), do: false

  # 64*T1, the lifetime of a non-INVITE client transaction (RFC 3261 §17.1.2.2):
  # the transaction in flight has ended by then, answered or not. The timer is
  # the one an ended subscription lingers on, and stops the dialog the same way.
  defp linger(state) do
    state = cancel_expiration_timer(state)

    %SIP.DialogImpl{
      state
      | expirationtimer: :erlang.start_timer(32_000, self(), :subscription_linger)
    }
  end

  defp app_alive?(%SIP.DialogImpl{app: app}) when is_pid(app), do: Process.alive?(app)
  defp app_alive?(_state), do: false

  # The INVITE client transaction kept alive past its 2xx, for the ACK the
  # application owes it (RFC 3261 §13.2.2.4). `:established` is what tells that
  # answer from a leg still ringing — an INVITE client transaction exists in both
  # cases, and only one of them has a 2xx to acknowledge.
  #
  # An INVITE client transaction that HAS been ACKed is not among these: the ACK
  # path drops it from the map (it lives on outside the dialog, absorbing the far
  # end's retransmissions), so "still holding one" means "still owing the ACK".
  defp pending_invite_transaction(%SIP.DialogImpl{state: :established} = state) do
    Enum.find_value(state.transactions, fn {pid, %{req: req, module: module}} ->
      if client_transaction?(module) and req.method == :INVITE, do: pid
    end)
  end

  defp pending_invite_transaction(_state), do: nil

  defp pending_client_transaction?(state) do
    Enum.any?(transactions_of(state), fn {pid, %{module: module}} ->
      client_transaction?(module) and Process.alive?(pid)
    end)
  end

  # RFC 3261 §15: the BYE is the only way to end an established dialog, so the
  # far end is told rather than left off-hook on a call nobody is in.
  defp hang_up_orphaned_dialog(state) do
    case send_in_dialog_request(state, hangup_request()) do
      # The BYE is on its way: the dialog stops when its transaction ends, as
      # it does for a BYE the application itself sent. Stopping here would take
      # that transaction with it (terminate/2 kills our client transactions).
      {{:ok, _transaction_pid}, state} ->
        {:noreply, state}

      # A BYE is already on its way — relayed by the application just before it
      # ended. The dialog stops when that transaction ends; stopping now would
      # kill it and leave it one chance on UDP. The linger is the net under it.
      {:already_closing, state} ->
        if pending_client_transaction?(state),
          do: {:noreply, linger(state)},
          else: {:stop, {:shutdown, :app_down}, state}

      # No transport, too many transactions: nothing more can be done for the
      # far end, and there is nothing left to wait for.
      {rc, state} ->
        Logger.warning(
          dialogpid: "#{inspect(self())}",
          module: __MODULE__,
          message: "Could not hang up the orphaned dialog: #{inspect(rc)}"
        )

        {:stop, {:shutdown, :app_down}, state}
    end
  end

  # A 2xx to our INVITE that no application is left to ACK.
  #
  # The ACK of a 2xx belongs to the UAC core — the application — in a transaction
  # of its own (RFC 3261 §13.2.2.4), which is why the caller above keeps the
  # client transaction alive instead of closing it. With no application there, the
  # ACK never comes: the callee retransmits its 200 until it gives up and is left
  # in a call that nobody is in, off-hook, while the caller who asked for it has
  # long gone.
  #
  # Two ways to get here, and the answer is the same for both:
  #
  #   * the answer crossed the cancellation. RFC 3261 §16.7 — cancelling *asks*,
  #     it does not decide, and the transaction is over only when a final response
  #     says so. A B2BUA scenario that ends on the CANCEL (`scenario_aborted`) is
  #     already gone when the 2xx lands. Seen in production 2026-08-11: the callee
  #     answered ~20 s after the caller had hung up;
  #   * the application simply died — a crash, an instance the pool reclaimed.
  #
  # There is no lawful alternative to ACK-then-BYE (§15 makes the BYE the only way
  # to end an established dialog), so the framework does it rather than leaving
  # every scenario to remember. A scenario that wants to *observe* the race — it
  # is a billable event — still can; this is the floor, not the ceiling (see
  # docs/design/DESIGN-SBB.md).
  #
  # No waiting is involved, and that is the point: the dialog outlives its
  # application, so it is simply here when the answer arrives.
  defp answer_nobody_awaits(state, transact_pid) do
    if app_alive?(state) do
      state
    else
      Logger.warning(
        dialogpid: "#{inspect(self())}",
        module: __MODULE__,
        message:
          "2xx received with no application left to ACK it: acknowledging and " <>
            "hanging up, so the far end is not left off-hook"
      )

      ack_and_hang_up(state, transact_pid)
    end
  end

  # ACK the 2xx, then BYE: the only lawful way out of a dialog that connected
  # with nobody left in it (RFC 3261 §13.2.2.4 and §15). Shared with the
  # application-is-gone path (`handle_info({:DOWN, …})`), which reaches the same
  # situation from the other side — there the answer came first and the
  # application died after it.
  #
  # The BYE goes out on the next message rather than here: it must follow the ACK
  # on the wire, and `send_in_dialog_request/2` starts a transaction of its own —
  # not something to nest inside the response handling that is still unwinding.
  defp ack_and_hang_up(state, transact_pid) do
    SIP.Transac.ack_uac_transaction(transact_pid)
    send(self(), :hang_up_unowned_dialog)
    close_transaction(state, transact_pid)
  end

  # The BYE that ends a dialog whose application is gone (see
  # `answer_nobody_awaits/2`). Every addressing field is a placeholder:
  # `send_in_dialog_request/2` fills in Call-ID, CSeq, both identities and their
  # tags, the route set and the remote target.
  defp hangup_request do
    uri = %SIP.Uri{userpart: nil, domain: nil}

    %{
      "Max-Forwards" => "70",
      method: :BYE,
      ruri: uri,
      from: uri,
      to: uri,
      useragent: Application.get_env(:elixip2, :useragent, "Elixipp/0.1"),
      callid: nil,
      contentlength: 0
    }
  end

  defp wrap_tag(nil, msg), do: msg
  defp wrap_tag(tag, msg) when is_atom(tag), do: {tag, msg}

  # Client transactions are `start_link`ed from this process. Until this flag was
  # set, one of them crashing killed the dialog by exit signal — which does NOT
  # run `terminate/2`, so the application was never sent the
  # `{:dialog_terminated, …}` its whole cleanup hangs off, and a B2BUA leg simply
  # went quiet (design §14.2, path (a)).
  #
  # Trapping turns that signal into a message `handle_info({:EXIT, …})` acts on,
  # and — the reason it is the first decision of §14.4 — makes `terminate/2` run
  # on EVERY exit path, which is what promotes the dialog-terminated contract from
  # a convention to an invariant.
  defp trap_transaction_exits, do: Process.flag(:trap_exit, true)

  @impl true
  @spec init(
          {map(), :inbound | :outbound, pid(), integer(), boolean(), {any(), any(), any()},
           atom() | nil, boolean()}
        ) :: {:ok, map()} | {:stop, atom() | {any(), any()}}

  def init({req, :inbound, pid, timeout, debug, dialog_id, tag, _forking, remote_aor})
      when is_req(req) do
    trap_transaction_exits()
    {fromtag, callid, totag} = dialog_id
    # Generate totag if needed
    totag = if is_nil(totag), do: generate_from_or_to_tag(), else: totag

    # The GenServer :via name only registered the id derived from the initial
    # request, which carries no To tag: {fromtag, callid, nil}. Also register
    # the complete dialog id so in-dialog requests bearing our totag (ACK of a
    # 2xx, BYE, re-INVITE…) can be matched back to this dialog (RFC 3261 §12).
    if is_nil(elem(dialog_id, 2)) do
      Registry.register(Registry.SIPDialog, {fromtag, callid, totag}, :completedialog)
    end

    # A refresh of this registration comes back with the same Call-ID but a From
    # tag of its own, which no triplet above can match. The stable key is what
    # keeps ONE registrar session per registration instead of one per refresh
    # (SIP.Dialog.registration_id/1). An {:error, {:already_registered, _}} here
    # means two REGISTERs of the same registration raced: the loser keeps its
    # triplet and behaves as before.
    if req.method == :REGISTER do
      _ = Registry.register(Registry.SIPDialog, SIP.Dialog.registration_id(req), :registration)
    end

    state = %SIP.DialogImpl{
      msg: req,
      direction: :inbound,
      app: nil,
      tag: tag,
      dialogtimeout: timeout,
      debuglog: debug,
      transactions: %{},
      fromtag: fromtag,
      callid: callid,
      totag: totag,
      # An outbound dialog learns these from the establishing RESPONSE
      # (handle_UAC_response). An inbound one has them in the request that
      # created it, and nothing else will ever supply them — without this, an
      # in-dialog request we originate (BYE at end of media, re-INVITE) has no
      # remote target to be routed to.
      remotetarget: Map.get(req, :contact),
      routeset: Map.get(req, :recordroute, []),
      allows: allows(req.method),
      remote_aor: remote_aor,
      created_at: DateTime.utc_now()
    }

    # `pid` is the server transaction that created this dialog — recorded like
    # every other one, with the request it carries.
    state = add_transaction(state, pid, req, uas_module(req)) |> SIP.Dialog.Events.dispatch()

    # A session interval below our floor is refused before any application is
    # bound (RFC 4028 §8.1): the caller retries at once with our Min-SE, and an
    # application dispatched first would have a call to set up for nothing.
    case SessionTimer.too_small(req) do
      nil ->
        dispatch_inbound(state, req, pid)

      min_se ->
        reject_dialog(
          state,
          422,
          "Session Interval Too Small",
          SessionTimer.too_small_fields(min_se)
        )
    end
  end

  # Dialog started by an outbound request
  def init({req, :outbound, pid, timeout, debug, dialog_id, tag, forking, remote_aor})
      when is_req(req) do
    trap_transaction_exits()
    {fromtag, callid, _totag} = dialog_id

    state = %SIP.DialogImpl{
      msg: req,
      direction: :outbound,
      tag: tag,
      # Declared up front: the first branch goes out with the dialog, so its
      # failure must not tear the dialog down when more targets are waiting.
      forking: forking != false,
      dialogtimeout: timeout,
      debuglog: debug,
      transactions: %{},
      fromtag: fromtag,
      callid: callid,
      totag: nil,
      # Empty, as §12.2.2 has it — see check_seqno/2.
      cseqin: nil,
      allows: allows(req.method),
      remote_aor: remote_aor,
      created_at: DateTime.utc_now()
    }

    state = bind_app(state, pid) |> SIP.Dialog.Events.dispatch()

    req = SessionTimer.decorate_request(state, req)
    {state, req} = fix_outbound_request(state, req, true)
    state = SessionTimer.note_local_sdp(state, offer_sdp(req))

    try do
      # In case of an outbound dialog, start a, UAC transaction
      case SIP.Transac.start_uac_transaction(req, timeout) do
        {:ok, transaction_pid, modmsg} ->
          send_to_app(state, {:onnewdialog, :ok, transaction_pid})

          branches =
            if forking != false, do: %{transaction_pid => modmsg.ruri}, else: state.branches

          %SIP.DialogImpl{state | msg: modmsg, branches: branches}
          |> add_transaction(transaction_pid, modmsg, uac_module(modmsg))
          |> arm_expiration_timer(modmsg)
          |> arm_initial_rung(forking)
          # This returns { :ok, newstate } as expected by init()
          |> check_closing_transaction(modmsg, transaction_pid)

        {code, _extra} ->
          Logger.error(
            module: __MODULE__,
            dialogpid: self(),
            message: "Failed to create client transaction, err: #{code}."
          )

          # `{:stop, reason}` — the 2-tuple init/1 actually accepts. The 3-tuple
          # that stood here is not a valid init return, so GenServer answered the
          # caller {:error, {:bad_return_value, …}} and the real error code, the
          # one worth reporting, never reached it.
          {:stop, code}

        :no_transport_available ->
          Logger.debug(
            module: __MODULE__,
            dialogpid: self(),
            message:
              "Failed to create client transaction because we could not find / start a suitable transport."
          )

          {:stop, :no_transport_available}
      end
    rescue
      err ->
        Logger.error(
          module: __MODULE__,
          dialogpid: self(),
          message: "Failed to create client transaction. Exception occurred."
        )

        Logger.error(Exception.format(:error, err, __STACKTRACE__))
        {:stop, :transactionfailure}
    end
  end

  defp dispatch_inbound(state, req, pid) do
    # Dispatch the initial request to the upper layer. `pid` is the server
    # transaction that created this dialog; it is forwarded so the processing
    # module (e.g. a registrar) knows which transaction to reply on.
    case SIP.Session.ConfigRegistry.dispatch(self(), req, pid) do
      {:accept, app_id} ->
        Logger.debug(
          dialogpid: "#{inspect(self())}",
          module: __MODULE__,
          message: "Bound dialog to app process #{inspect(app_id)}"
        )

        # Send the message to the newly created app layer
        send(app_id, wrap_tag(state.tag, {req.method, req, pid, self()}))

        # Arm the dialog's lifetime from the request that CREATED it, exactly as
        # `handle_cast({:sipmsg, …})` does for every later one. Only that in-dialog
        # path used to arm it, so a REGISTER accepted on the FIRST request — the
        # normal case for a client that pre-authenticates with a cached nonce, hence
        # answered 200 with no 401 in between — produced a dialog with no expiration
        # timer at all: nothing would ever expire it. Over a connected transport it
        # lived until the connection dropped, over UDP forever, and the registrar
        # session riding it stayed in `kelictl monitor` beside the live one.
        #
        # Observed on 2026-08-11 with a Linphone re-enabling its account: it
        # re-registers its previous Call-ID (pre-authenticated → 200 at once, no
        # timer) *and* opens a new one (401 → in-dialog 200 → timer armed), leaving
        # two registrar sessions for one binding, the first of them immortal.
        #
        # `arm_expiration_timer/2` is a no-op for anything but a REGISTER, so an
        # inbound INVITE dialog is unaffected.
        {:ok, arm_expiration_timer(state, req) |> bind_app(app_id)}

      # Session has not been created. Abort dialog and propagate the requested
      # SIP status. The stop reason is the 5-tuple
      # {:reject, code, reason, fields, totag} — a VALID GenServer.init/1 stop
      # return — which SIP.Dialog.start_dialog and process_incoming_request map
      # back to a SIP response on the server transaction (registrar quota 503,
      # UAS domain control 604, …). The totag (generated above) is embedded
      # because a reply with code > 100 needs one.
      {:reject, code, reason} ->
        reject_dialog(state, code, reason, [])

      # A refusal that has to carry a header to be actionable — the `Allow-Events`
      # of a 489 (RFC 6665 §4.4.7), as mandatory to a watcher as `Min-Expires` is
      # on a 423: without it the peer is told "not that package" and never which
      # ones it could ask for. The fields travel with the code rather than being
      # composed here, because what a domain serves is the application's to know.
      {:reject, code, reason, fields} when is_list(fields) ->
        reject_dialog(state, code, reason, fields)
    end
  end

  defp reject_dialog(state, code, reason, fields) do
    Logger.info(
      dialogpid: "#{inspect(self())}",
      module: __MODULE__,
      message: "App rejected the request with #{code} #{reason}. Aborting dialog creation."
    )

    {:stop, {:reject, code, reason, fields, state.totag}}
  end

  @impl true
  @doc """
  Invoked when the dialog GenServer stops (end of call: BYE in either direction,
  timeout, or failure). Notifies the bound application process so it can release
  resources tied to the call lifetime (e.g. media). The dialog pid passed in the
  message is `self()` here, i.e. the same pid the app knows as its dialog.
  """
  def terminate(reason, state) do
    # Unwrap {:shutdown, r} (used e.g. for a clean CANCEL teardown) so the app
    # sees the bare reason it expects, preserving the {:dialog_terminated, _, r}
    # contract. Bare-atom reasons (:normal, :tcp_closed, …) pass through.
    reason =
      case reason do
        {:shutdown, r} -> r
        r -> r
      end

    # A call ended by its session timer stops like any other, on the answer to
    # the BYE that ended it; what the application is told is why.
    reason =
      if reason == :normal and SessionTimer.expired?(state), do: :session_expired, else: reason

    stop_client_transactions(state)

    # A subscription whose dialog is gone cannot continue, and the application is
    # owed exactly one termination event whichever way it ended. `invariant` is
    # RFC 6665 §4.1.3\'s reason for a subscription ended by something other than
    # its own lifecycle, which is what a transport dropping or a crash is. It goes
    # out BEFORE {:dialog_terminated, …} so a scenario that ends on the latter
    # still sees it.
    state = notify_subscription_end(state, :invariant)

    # The paths that know why they ended have said so (`Events.ended/2`); a
    # CANCEL and an external `terminate/2` only carry their reason here.
    state
    |> SIP.Dialog.Events.ended(if reason == :cancelled, do: :cancelled, else: :error)
    |> SIP.Dialog.Events.transition(:terminated)

    unless page_dialog?(state), do: send_to_app(state, {:dialog_terminated, self(), reason})

    :ok
  end

  # The dialog an out-of-dialog MESSAGE opened on its way in (RFC 3428 §4: page
  # mode creates no dialog; this one only holds the transaction for 60 s). Its end
  # says nothing to the application — no call, no leg, no media hangs off it — and
  # a conversation serving many MESSAGEs would receive one such event per message,
  # piling up in its mailbox or waking a catch-all clause for nothing
  # (chat-basic-plan, C3b). An outbound page's dialog is not concerned: its relay
  # reads the end as the page failing.
  defp page_dialog?(%SIP.DialogImpl{direction: :inbound, msg: %{method: :MESSAGE}}), do: true
  defp page_dialog?(_state), do: false

  # Take the dialog's client transactions down with it.
  #
  # They are linked to us, but a dialog stopping `:normal` propagates a signal
  # they ignore — so an ICT whose dialog just died kept retransmitting its INVITE
  # every T1..T2 until timer B, on the wire, for a call nobody was following any
  # more (design §14.2, defect c-4).
  #
  # SERVER transactions are deliberately left alone: an IST that answered 2xx is
  # still retransmitting it until the ACK comes back, and that ACK is the last
  # thing the far end owes us — killing it would strand a call that did connect.
  defp stop_client_transactions(state) do
    for {pid, %{module: module}} <- transactions_of(state),
        client_transaction?(module) and Process.alive?(pid) do
      Process.exit(pid, :shutdown)
    end

    :ok
  end

  # `terminate/2` may be handed a state that never became one (an init that
  # stopped early), so read the field defensively — this is the one path that
  # must not raise.
  defp transactions_of(%SIP.DialogImpl{transactions: t}) when is_map(t), do: t
  defp transactions_of(_state), do: %{}

  defp close_transaction(state, uas_t) do
    # A transaction that is gone can no longer be told about the ACK (it dies on
    # timer H). Clearing the field here means the 2xx path must record the IST
    # *after* calling this, which is what it does.
    ist = if state.ist_awaiting_ack == uas_t, do: nil, else: state.ist_awaiting_ack

    %SIP.DialogImpl{
      state
      | transactions: Map.delete(state.transactions, uas_t),
        trans_alias: Map.delete(state.trans_alias, uas_t),
        ist_awaiting_ack: ist
    }
  end

  # Remember the INVITE server transaction that just answered 2xx: only the ACK
  # stops its retransmissions, and the ACK is delivered here, not to it.
  defp await_ack(state, req, resp_code, uas_t)
       when req.method == :INVITE and resp_code in 200..299 and is_pid(uas_t) do
    %SIP.DialogImpl{state | ist_awaiting_ack: uas_t}
  end

  defp await_ack(state, _req, _resp_code, _uas_t), do: state

  # An inbound dialog is established by the 2xx WE send to the request that
  # created it — the mirror of handle_UAS_response/3 doing it on receipt of a 2xx
  # on the outbound side. Nothing else ever set it, so an inbound dialog stayed
  # `:initial` for its whole life: `pending_invite_transaction/1` found no 2xx to
  # ACK on that leg, and every non-2xx final to a request we later sent INTO the
  # dialog read as "the initial request was rejected" and tore the dialog down.
  # The capture of 2026-08-21 shows the cost: a browser answering 488 to a
  # relayed re-offer killed the caller's dialog, so the B2BUA saw its caller hang
  # up, BYEd the callee, and answered 481 to the caller's own UPDATE and BYE.
  #
  # The CSeq pair tells the creating request from one received later — matched in
  # the head, so a request carrying none takes the fallback clause instead of
  # raising: send_in_dialog_request/2 keeps `msg` as the request that created the
  # dialog, and an inbound dialog never replaces it.
  #
  # A creating request answered 401/407 comes back under a new CSeq and still no
  # To tag: the 2xx to that replay is the one that establishes the dialog.
  defp establish_inbound(
         state = %SIP.DialogImpl{direction: :inbound, state: :initial, msg: %{cseq: cseq}},
         req = %{cseq: req_cseq},
         resp_code
       )
       when resp_code in 200..299 do
    if req_cseq == cseq or not SIP.Msg.Ops.in_dialog?(req) do
      Logger.debug(
        dialogpid: "#{inspect(self())}",
        module: __MODULE__,
        message: "Inbound dialog established"
      )

      %SIP.DialogImpl{state | state: :established} |> SIP.Dialog.Events.transition(:confirmed)
    else
      state
    end
  end

  defp establish_inbound(state, _req, _resp_code), do: state

  # The final non-2xx WE give the request that created an inbound dialog: the
  # call was refused here, whatever the code — except a challenge. A 401/407
  # asks for credentials, and the request comes back on this dialog under a new
  # CSeq (see `establish_inbound/3`). Read as a refusal, it marked every
  # authenticated call rejected, and the first reason recorded is the one its
  # end reports.
  defp refuse_inbound(
         state = %SIP.DialogImpl{direction: :inbound, state: :initial, msg: %{cseq: cseq}},
         %{cseq: cseq},
         resp_code
       )
       when resp_code in 300..699 and resp_code not in [401, 407],
       do: SIP.Dialog.Events.ended(state, :rejected)

  defp refuse_inbound(state, _req, _resp_code), do: state

  # Counterpart of await_ack/4: the ACK arrived, so release the IST. Cast once —
  # the transaction ignores the ACK retransmissions that follow, and it may
  # already have died on timer H.
  defp confirm_ist(state, ack) do
    if is_pid(state.ist_awaiting_ack) do
      SIP.Transac.confirm_uas_transaction(state.ist_awaiting_ack, ack)
      %SIP.DialogImpl{state | ist_awaiting_ack: nil}
    else
      state
    end
  end

  @impl true
  def handle_call({:setapppid, app_pid}, _from, state) do
    if state.direction == :inbound and state.app == nil do
      {:reply, :ok, bind_app(state, app_pid)}
    else
      {:reply, :alreadybound, state}
    end
  end

  # Obtain the call ID of a given dialog
  def handle_call(:getdialogid, _from, state) do
    {:reply, {state.fromtag, state.callid, state.totag}, state}
  end

  def handle_call({:set_remote_aor, aor}, _from, state)
      when is_nil(aor) or is_struct(aor, SIP.Uri) do
    {:reply, :ok, SIP.Dialog.Events.stamp(state, aor)}
  end

  # The name our Contact publishes on this leg, kept where every send of the dialog
  # already reads it: the R-URI routing of the request that created the dialog
  # (send_in_dialog_request/2 copies it onto each request) — and from there onto
  # each response, through with_contact_host/2.
  def handle_call({:set_contact_host, host}, _from, %{msg: %{ruri: %SIP.Uri{} = ruri}} = state) do
    {:reply, :ok,
     %SIP.DialogImpl{state | msg: %{state.msg | ruri: %SIP.Uri{ruri | contact_host: host}}}}
  end

  def handle_call({:set_contact_host, _host}, _from, state) do
    {:reply, {:error, :no_initial_request}, state}
  end

  def handle_call(:info, _from, state) do
    {:reply, SIP.Dialog.Events.info(state), state}
  end

  # Is the request that created this dialog answered 2xx, i.e. is there a session
  # here for a BYE to end (RFC 3261 §12.1, §15)?
  #
  # The dialog's own word, because nothing outside it can derive the answer. An
  # INBOUND dialog mints its To tag when it is created, so a caller reading the
  # dialog id sees a complete triplet on a call that is merely ringing — and,
  # reading it as "established", BYEs a phone that was never answered.
  def handle_call(:established?, _from, state) do
    {:reply, state.state == :established, state}
  end

  # Digest algorithm advertised by the short-path challenge below.
  #
  # MD5, for the same reason kelixip settled on it (`Kelix.Auth`): the algorithm
  # must be one the *verifier* can reproduce, and a UAC holds a single HA1 computed
  # once from its `ctx.algorithm` (default MD5) — the clear password is not kept, so
  # it cannot re-derive an HA1 for another algorithm. Challenging SHA256 here made
  # every elixip UAC answer with an MD5 HA1 hashed as SHA256, i.e. a digest that can
  # only ever be wrong (a plain 403, with nothing in the logs pointing at the
  # algorithm). It is also the broadest client support.
  @default_challenge_algorithm "MD5"

  # Reply to an in_dialog request with a 401/407 challenge.
  #
  # Short path — the 5th arg is a **binary realm**: the framework builds the digest
  # challenge itself, minting a stateless `SIP.Auth.Nonce` for that realm. Nothing
  # is stored: the application validates the nonce it gets back with
  # `SIP.Auth.Nonce.validate/3` (see `scenarios/uas_register.exs`). Pass
  # `{realm, algorithm}` to advertise something else than the default above
  # (`challenge_registration(…, algorithm: …)`).
  #
  # A 401/407 whose 5th arg is a keyword list (e.g. `[wwwauthenticate: params]`)
  # falls through to the generic clause below, which sends the response with the
  # caller-built header verbatim. kelixip uses that one to add `qop=auth` /
  # `stale` (design §7.3) via `Kelix.Auth`.
  def handle_call({:replyreq, req, resp_code, reason, realm}, from, state)
      when resp_code in [401, 407] and is_binary(realm) do
    handle_call(
      {:replyreq, req, resp_code, reason, {realm, @default_challenge_algorithm}},
      from,
      state
    )
  end

  def handle_call({:replyreq, req, resp_code, reason, {realm, algorithm}}, _from, state)
      when resp_code in [401, 407] and is_binary(realm) and is_binary(algorithm) do
    auth = %{realm: realm, algorithm: algorithm, authproc: "Digest"}

    {ret, uas_t} =
      SIP.Transac.reply_req(
        req,
        resp_code,
        reason,
        auth,
        state.totag,
        Map.keys(state.transactions)
      )

    # reply_req/6 answers {:ok, nonce} on the challenge path; the nonce needs no
    # bookkeeping now, so normalize it to the usual :ok.
    ret = if match?({:ok, _nonce}, ret), do: :ok, else: ret
    {:reply, ret, add_totag(state, nil) |> close_transaction(uas_t)}
  end

  def handle_call({:replyreq, req, resp_code, reason, upd_field}, _from, state) do
    # Whoever composed this 2xx — a scenario, a B2BUA relaying the far end's — the
    # session timer of THIS leg is the dialog's to state (RFC 4028 §9).
    {upd_field, negotiated} = SessionTimer.decorate_reply(state, req, resp_code, upd_field)
    upd_field = with_contact_host(upd_field, state)

    {ret, uas_t} =
      SIP.Transac.reply_req(
        req,
        resp_code,
        reason,
        upd_field,
        state.totag,
        Map.keys(state.transactions)
      )

    state =
      if ret == :ok,
        do: state |> SessionTimer.arm(negotiated) |> SessionTimer.note_reply_sdp(upd_field),
        else: state

    state =
      case resp_code do
        100 ->
          state

        rc when rc in 101..199 ->
          add_totag(state, nil) |> SIP.Dialog.Events.transition(:early)

        rc when rc in 200..699 ->
          # await_ack/4 after close_transaction/2: the latter clears the field.
          add_totag(state, nil)
          |> close_transaction(uas_t)
          |> await_ack(req, resp_code, uas_t)
          |> refuse_inbound(req, resp_code)
          |> establish_inbound(req, resp_code)

        _ ->
          raise "Unsupported response code #{resp_code}"
      end

    # The BYE we have just answered 2xx ends the dialog (RFC 3261 §15.1.2), in
    # both directions: the far end hanging up closes the dialog exactly as our own
    # BYE does, and `handle_UAS_response/3` only ever read the case where WE sent
    # it. So a dialog that RECEIVED a BYE stayed `:established` — for the full
    # 1800 s of its expiration timer, since arm_expiration_timer/2 is a no-op for
    # a BYE — and the application was never sent {:dialog_terminated, …} at all.
    #
    # Two things came of that, both seen in traffic (2026-08-12, callee hangs up
    # on direct-call-with-auth.exs): one leaked dialog process per call ended by
    # the far end, and — because the B2BUA teardown asks the dialog whether it is
    # still established (SIP.Session.B2bua.release_legs/1) — a second, unsolicited
    # BYE sent to the party that had just hung up, which answered it 481.
    if resp_code in 200..299 and is_pid(uas_t) and uas_t == state.closing_transaction do
      Logger.info(
        dialogpid: "#{inspect(self())}",
        module: __MODULE__,
        message:
          "Dialog closed by the far end's BYE (answered #{resp_code}). " <>
            "Final state: terminated"
      )

      # The NIST that carried the BYE is deliberately left alive by terminate/2
      # (stop_client_transactions/1 spares server transactions): it still has to
      # absorb the retransmissions of a BYE whose 200 has not arrived yet.
      state = SIP.Dialog.Events.ended(state, :remote_bye)
      {:stop, :normal, ret, %SIP.DialogImpl{state | state: :terminated}}
    else
      {:reply, ret, state}
    end
  end

  # Send the dialog's INITIAL request to one more target, as another branch of
  # this dialog (RFC 3261 §16.6 / kamailio TM). The dialog-forming fields are
  # shared verbatim — Call-ID, From tag and CSeq all come from `state.msg`, which
  # `fix_outbound_request/3` already fixed — and only the Request-URI differs;
  # the fresh Via branch comes free, since a client transaction mints its own.
  #
  # Deliberately NOT subject to the four-transaction cap of
  # `send_in_dialog_request/2`: that cap bounds in-dialog traffic, while these are
  # attempts at the *same* request, and a hunt down a long contact list is exactly
  # what it must not truncate.
  # A LIST of targets arms them all in one call, and that atomicity is the point:
  # a parallel rung armed one target at a time races its own first branch. A 404
  # arriving between two arms finds an empty branch table, reads as "the last
  # branch died", and is relayed to the caller while two more phones are about to
  # ring. Inside one handle_call nothing can interleave.
  def handle_call({:fork_branch, target, opts}, _from, state) do
    cond do
      state.direction != :outbound ->
        {:reply, {:error, :not_outbound}, state}

      # A dialog exists once a branch answered 2xx; there is nothing left to hunt.
      state.state not in [:initial, :uac_challenged] ->
        {:reply, {:error, :already_established}, state}

      is_nil(state.msg) ->
        {:reply, {:error, :no_initial_request}, state}

      true ->
        arm_rung(restamp_initial_request(state, opts), target, branch_headers(opts))
    end
  end

  def handle_call({:in_dialog_ruri, req}, _from, state) do
    {:reply, address_in_dialog(req, state).ruri, state}
  end

  @doc "Handle call to send out a new in-dialog request"
  def handle_call({:newreq, req}, _from, state) when is_req(req) do
    # An app-initiated OPTIONS supersedes the automatic dialog keepalive: disarm it
    # so both don't run in parallel and so the OPTIONS responses flow back up to the
    # app (see KeepAlive.response?/2 gating in the {:response, ...} path). The
    # ownership is recorded, so a later start_options_keepalive/1 declines instead of
    # quietly re-arming a second sender.
    state =
      if req.method == :OPTIONS do
        %SIP.DialogImpl{KeepAlive.cancel(state) | keepalive_owner: :app}
      else
        state
      end

    {rc, state} = send_in_dialog_request(state, req)
    {:reply, rc, state}
  end

  # ACK the 2xx this dialog is still holding an INVITE client transaction for, if
  # it is holding one. Answers `:ok` when it did, `:none` when there was nothing
  # to acknowledge — either way without a word, because "already ACKed" is the
  # ordinary case for every caller of this.
  #
  # The ACK of a 2xx is the application's (RFC 3261 §13.2.2.4), which is why the
  # transaction is kept past the response instead of closed; this is how an
  # application says "I am not going to send it after all, do it for me" on its
  # way to hanging the call up. A BYE on a dialog whose 2xx was never acknowledged
  # is not lawful — §15 ends an established dialog, and one the far end is still
  # retransmitting its answer for is not established as far as it is concerned.
  #
  # `state.state == :established` is what tells a 2xx already received from a leg
  # still ringing: an INVITE client transaction exists in both cases, and ACKing a
  # provisional would be nonsense.
  def handle_call(:ack_pending_invite, _from, state) do
    case pending_invite_transaction(state) do
      nil ->
        {:reply, :none, state}

      transact_pid ->
        SIP.Transac.ack_uac_transaction(transact_pid)
        {:reply, :ok, close_transaction(state, transact_pid)}
    end
  end

  def handle_call({:cancel, transact_pid}, _from, state) do
    transact_pid = real_tid(state, transact_pid)

    if Map.has_key?(state.transactions, transact_pid) do
      reply = SIP.Transac.cancel_uac_transaction(transact_pid)
      {:reply, reply, state}
    else
      {:reply, :nosuchtransaction, state}
    end
  end

  # Handle call to send out an ACK for an INVITE request.
  #
  # The transaction is dropped from the dialog here although it goes on living for
  # 64*T1 (SIP.Trans.Timer `:after_ack`): those are two different jobs. What the
  # transaction stays alive for is the far end's own retransmissions — a 2xx it
  # sends again because it has not seen this ACK is routed to it by the transaction
  # registry, and it answers with the ACK it kept, alone, with neither this layer
  # nor the application involved (RFC 3261 §13.2.2.4). What THIS map holds is the
  # dialog's work in flight, and it is capped at four: leaving acknowledged
  # transactions in it made a Linphone call that re-INVITEs five times in 30 s (its
  # video negotiation) hit the cap and lose the fifth — dropped as "too many open
  # transactions" on a call where nothing at all was open.
  #
  # So a second `{:ack, …}` for the same transaction — a caller re-ACKing a 2xx it
  # saw twice — finds nothing here, and that is not a problem to solve: whoever
  # needs that ACK asks for it by retransmitting its 2xx, and gets it from the
  # transaction. It must simply not read as a failure (SIP.Session.B2bua
  # `ack_lasterr/1`).
  def handle_call({:ack, transact_pid}, _from, state) do
    transact_pid = real_tid(state, transact_pid)

    if Map.has_key?(state.transactions, transact_pid) do
      reply = SIP.Transac.ack_uac_transaction(transact_pid)
      {:reply, reply, close_transaction(state, transact_pid)}
    else
      # Info, not a warning: this is what an ACK the caller sent twice looks like
      # from here, and traffic says that is once per established call — a UA that
      # takes longer than T1 to ACK gets our 2xx again and answers it again, which
      # is what §13.2.2.4 asks of it. A warning on every call is a warning nobody
      # reads. The line stays because it is also the only trace of the real fault
      # it could be — an ACK correlated onto a transaction that was never the right
      # one — so it names both readings.
      Logger.debug(
        dialogpid: "#{inspect(self())}",
        module: __MODULE__,
        message:
          "No transaction #{inspect(transact_pid)} to ACK: already acknowledged and released " <>
            "(an ACK retransmission), or never this dialog's. Nothing sent."
      )

      {:reply, :nosuchtransaction, state}
    end
  end

  # ── The subscription this dialog carries (RFC 6665) ─────────────────────────

  # Take the subscription over: fill the columns only this process knows, arm the
  # granted deadline, and — on the watcher's side — the refresh.
  #
  # The struct comes back completed because the session layer stores it and the
  # kelixip collection will write it as an `active_watchers` row: both tags, the
  # CSeqs, the route set and the two Contacts are dialog state, and nothing above
  # this layer can answer them.
  def handle_call({:set_subscription, sub}, _from, state) do
    sub = %SIP.Subscription{
      sub
      | callid: state.callid,
        # `to_tag` is the notifier's and `from_tag` the watcher's, on both sides:
        # the row describes the subscription, not the point of view. An inbound
        # dialog is the notifier, so its local tag IS the To tag — and an outbound
        # one is the watcher, whose local tag is the From tag. Both readings are
        # the same two fields of this state.
        to_tag: state.totag,
        from_tag: state.fromtag,
        local_cseq: state.cseq,
        remote_cseq: state.cseqin || 0,
        contact: contact_string(state.remotetarget),
        record_route: route_set_string(state.routeset),
        socket_info: socket_info(state)
    }

    granted = SIP.Subscription.remaining(sub)

    state =
      %SIP.DialogImpl{state | subscription: sub, subscription_lifetime: granted}
      |> arm_subscription_deadline(granted)
      |> arm_subscription_refresh(granted)

    {:reply, {:ok, sub}, state}
  end

  def handle_call({:set_expiration, seconds}, _from, state) do
    {:reply, :ok, arm_subscription_deadline(state, seconds)}
  end

  # The NOTIFY a notifier sends to say what the state is now. Composed here — the
  # Event of the subscription, the `Subscription-State: active;expires=<what is
  # left>` — and sent as a transaction of OUR own, so its 2xx is absorbed like the
  # keepalives' and never lands in the scenario's mailbox: a NOTIFY is the
  # framework's request, and the scenario has already been told it went out.
  def handle_call({:send_notify, _body, _ct}, _from, %SIP.DialogImpl{subscription: nil} = state) do
    {:reply, {:error, :no_subscription}, state}
  end

  def handle_call({:send_notify, body, content_type}, _from, state) do
    sub = state.subscription

    req =
      notify_request(
        state,
        SIP.Msg.Ops.subscription_state_value(SIP.Subscription.status(sub),
          expires: SIP.Subscription.remaining(sub)
        ),
        body,
        content_type
      )

    {rc, state} = send_in_dialog_request(state, req)
    {:reply, normalize_send(rc), mark_internal(state, rc)}
  end

  # The subscription ends now, on purpose. Same three steps as the deadline below,
  # and deliberately the same code: "exactly one final NOTIFY and exactly one
  # {:subscription_terminated, …}" is a promise about this function, not about the
  # discipline of whoever calls it.
  def handle_call({:end_subscription, reason}, _from, state) do
    case state |> finish_subscription(reason) |> close_after_subscription() do
      {:noreply, state} -> {:reply, :ok, state}
      {:stop, why, state} -> {:stop, why, :ok, state}
    end
  end

  def handle_call(:app_drives_refresh, _from, state) do
    state = cancel_refresh_timer(state)
    {:reply, :ok, %SIP.DialogImpl{state | refresh_owner: :app}}
  end

  # The application announces that *it* drives the OPTIONS keepalive: stand down.
  # Called before any OPTIONS is sent, so the two mechanisms never overlap — even
  # for one period, which was enough to leave a stray response behind.
  def handle_call(:app_drives_keepalive, _from, state) do
    {:reply, :ok, %SIP.DialogImpl{KeepAlive.cancel(state) | keepalive_owner: :app}}
  end

  # Handle call to start options keepalive
  def handle_call(:option_keepalive, _from, state) do
    cond do
      state.keepalive_owner == :app ->
        Logger.warning(
          dialogpid: "#{inspect(self())}",
          module: __MODULE__,
          message:
            "OPTIONS keepalive already driven by the application on this dialog: " <>
              "not arming the dialog one (they are exclusive)."
        )

        {:reply, {:error, :app_driven}, state}

      state.msg.method == :REGISTER ->
        {:reply, :ok, KeepAlive.arm(state)}

      true ->
        Logger.warning(
          dialogpid: "#{inspect(self())}",
          module: __MODULE__,
          message: "Cannot start OPTIONS keepalive on an #{state.msg.method} dialog"
        )

        {:reply, :baddialogtype, state}
    end
  end

  defp check_closing_transaction(state, msg, transact_pid) when msg.method in [:BYE] do
    {:ok, %SIP.DialogImpl{state | closing_transaction: transact_pid}}
  end

  defp check_closing_transaction(state, _msg, _transact_pid) do
    {:ok, state}
  end

  defp check_allows(state, msg) do
    if msg.method in state.allows do
      {:ok, state}
    else
      {:notallowed, state}
    end
  end

  # RFC 3261 §12.2.2: "If the remote sequence number was empty, it MUST be set to
  # the value of the sequence number in the CSeq". An outbound dialog has heard
  # nothing from the far end yet, so its remote sequence number IS empty — and the
  # 1 it used to be initialised to rejected the first in-dialog request numbered 1
  # with a 500 Out of order. Every notifier in the field numbers its first NOTIFY
  # CSeq 1, so that was the whole subscription, answered 500 before the scenario
  # ever saw it.
  # A refresh asking for less than our floor is refused like the INVITE that
  # created the call would have been (RFC 4028 §8.1); the session goes on under
  # the interval already in force.
  defp check_session_interval(state, msg) do
    case SessionTimer.too_small(msg) do
      nil -> {:ok, state}
      min_se -> {{:interval_too_small, min_se}, state}
    end
  end

  defp check_seqno(state = %SIP.DialogImpl{cseqin: nil}, msg) do
    [seqno, _cmethod] = msg.cseq
    {:ok, %SIP.DialogImpl{state | cseqin: seqno}}
  end

  defp check_seqno(state, msg) do
    [seqno, _cmethod] = msg.cseq

    if seqno > state.cseqin do
      {:ok, %SIP.DialogImpl{state | cseqin: seqno}}
    else
      {:out_of_order, state}
    end
  end

  defp send_req_to_app(state, msg, transact_pid) do
    # Forward request to app layer
    send_to_app(state, {msg.method, msg, transact_pid, self()})

    Logger.debug(
      dialogpid: self(),
      module: __MODULE__,
      message: "Forwarded request to app process #{inspect(state.app)}"
    )

    {:ok, state}
  end

  # Invoked when dialog process receives sip request
  # sent by calling process_incoming_request(). Typically
  # from NIST or IST transaction processes. Also get

  # ACK to a 2xx: it carries no transaction (RFC 3261 §17.2.3) and reuses the
  # INVITE CSeq, so it must bypass the generic in-dialog pipeline (on_new_transaction
  # would drop it and check_seqno would reject it). Forward it as an app event;
  # its body may carry a delayed SDP offer. Nothing to reply to an ACK (pid nil).
  #
  # It is also the *only* place the INVITE server transaction can learn that its
  # 2xx got through: the ACK of a 2xx carries a fresh top Via branch (a proxy
  # re-branches it — it is a transaction of its own, §17.1.1.3), so it never
  # matches the IST in Registry.SIP.Transac and is dispatched straight here. Left
  # unaware, the IST retransmitted the 200 OK every T1..T2 until timer H fired 32 s
  # later — on a call that was up and talking. Hand it the ACK so it terminates.
  @impl true
  def handle_cast({:sipmsg, msg, _transact_pid}, state) when is_req(msg) and msg.method == :ACK do
    state = confirm_ist(state, msg)
    send_to_app(state, {:ACK, msg, nil, self()})
    {:noreply, state}
  end

  # CANCEL: the IST has already replied 200 (CANCEL) + 487 (INVITE) and then
  # notified us. Surface the CANCEL to the app and tear the early dialog down;
  # terminate/2 will follow with {:dialog_terminated, _, :cancelled}. The
  # {:shutdown, _} reason avoids a spurious GenServer crash report.
  # NB: this also fires if an outbound (UAC) dialog receives a CANCEL — a rare
  # case where tearing down on {:shutdown, :cancelled} is equally acceptable.
  def handle_cast({:sipmsg, msg, transact_pid}, state)
      when is_req(msg) and msg.method == :CANCEL do
    send_to_app(state, {:CANCEL, msg, transact_pid, self()})
    {:stop, {:shutdown, :cancelled}, state}
  end

  # Asked to end from the outside (`SIP.Dialog.terminate/2`). `{:shutdown, reason}`
  # rather than a hand-rolled notification: terminate/2 unwraps it and delivers the
  # ONE {:dialog_terminated, _, reason} the application is owed — the same path a
  # transport drop and a CANCEL take.
  def handle_cast({:terminate, reason}, state) when is_atom(reason) do
    {:stop, {:shutdown, reason}, state}
  end

  # A NOTIFY inside a subscription (RFC 6665 §4.4.1) — i.e. on a dialog a
  # SUBSCRIBE created, which is what tells it from the implicit subscription of a
  # REFER, whose dialog was created by an INVITE and whose NOTIFYs the scenario
  # answers itself.
  #
  # Three things happen here that used to be nobody's:
  #
  #   1. **the 200 goes out from here**, before the application is even handed the
  #      request. A NOTIFY answered late — or not at all, because the scenario was
  #      parked in a state with no clause for it — makes the notifier tear the
  #      subscription down, and \"the scenario forgot to reply\" is not a failure
  #      mode a framework should leave available.
  #   2. **the remote tag is adopted from it.** The first NOTIFY routinely
  #      overtakes the 2xx it belongs to (§4.2.1.2 has the notifier send the 2xx
  #      first, and UDP reorders anyway), so it may be the first thing that ever
  #      names the far end. `SIP.Dialog.process_incoming_request/3` is what routed
  #      it here on Call-ID plus our own tag.
  #   3. **a terminated `Subscription-State` ends the subscription**, with the
  #      reason it carries, through the single function that promises exactly one
  #      termination event.
  def handle_cast({:sipmsg, msg, transact_pid}, state)
      when is_req(msg) and msg.method == :NOTIFY and is_map(state.msg) and
             state.msg.method == :SUBSCRIBE do
    with {:ok, state} <- on_new_transaction(state, msg, transact_pid),
         {:ok, state} <- check_allows(state, msg),
         {:ok, state} <- check_seqno(state, msg) do
      state = adopt_notify_tag(state, msg)

      {_ret, uas_t} =
        SIP.Transac.reply_req(msg, 200, "OK", [], state.totag, Map.keys(state.transactions))

      state = close_transaction(state, uas_t)
      send_to_app(state, {:NOTIFY, msg, transact_pid, self()})

      case SIP.Msg.Ops.subscription_state(msg) do
        {:terminated, params} ->
          state |> finish_subscription(notify_reason(params)) |> close_after_subscription()

        _still_alive ->
          {:noreply, state}
      end
    else
      {:notallowed, state} ->
        SIP.Transac.reply(transact_pid, 405, "Method not allowed", [], state.totag)
        {:noreply, state}

      {:out_of_order, state} ->
        SIP.Transac.reply(transact_pid, 500, "Out of order", [], state.totag)
        {:noreply, state}

      {:toomanytransactions, state} ->
        SIP.Transac.reply(transact_pid, 503, "Service Denied", [], state.totag)
        {:noreply, state}

      {:nonewtrans, state} ->
        {:noreply, state}
    end
  end

  # A second event package on a dialog that already carries a subscription.
  #
  # RFC 6665 §4.4.1 allows it — a subscription is keyed on the package and its
  # `id` as well as on the dialog — and v1 refuses it: real clients open one
  # dialog per subscription (Linphone does), and the machinery for several would
  # be written for nobody. The key carries the package from day one all the same,
  # so accepting them later widens nothing (design decision 3).
  #
  # A refresh of the SAME package is not this: it falls through to the ordinary
  # in-dialog path and reaches the scenario, which re-accepts it.
  def handle_cast({:sipmsg, msg, transact_pid}, state)
      when is_req(msg) and msg.method == :SUBSCRIBE and
             not is_nil(state.subscription) do
    case SIP.Msg.Ops.event_package(msg) do
      {name, _id} when name != nil ->
        if name == state.subscription.event do
          in_dialog_request(state, msg, transact_pid)
        else
          Logger.info(
            dialogpid: "#{inspect(self())}",
            module: __MODULE__,
            message:
              "Refusing event '#{name}' on a dialog already carrying " <>
                "'#{state.subscription.event}' (489)"
          )

          SIP.Transac.reply(transact_pid, 489, "Bad Event", [], state.totag)
          {:noreply, state}
        end

      _no_event ->
        SIP.Transac.reply(transact_pid, 489, "Bad Event", [], state.totag)
        {:noreply, state}
    end
  end

  # An in-dialog OPTIONS is a keepalive (RFC 3261 §11): the dialog answers it
  # itself with a 200 OK instead of forwarding it to the app. This keeps
  # registrar / call scenarios free of keepalive plumbing — they no longer need
  # to intercept {:OPTIONS, …} just to bounce back a 200 OK. The request still
  # runs through the transaction / allow / sequence-number checks so a stale
  # retransmit or an out-of-order OPTIONS is rejected like any other in-dialog
  # request.
  # Except on a dialog an inbound OPTIONS created: there the application serves
  # every OPTIONS — the re-submission after a 407 above all.
  def handle_cast({:sipmsg, msg, transact_pid}, state = %SIP.DialogImpl{direction: :inbound})
      when is_req(msg) and msg.method == :OPTIONS and state.msg.method == :OPTIONS do
    in_dialog_request(state, msg, transact_pid)
  end

  def handle_cast({:sipmsg, msg, transact_pid}, state)
      when is_req(msg) and msg.method == :OPTIONS do
    with {:ok, state} <- on_new_transaction(state, msg, transact_pid),
         {:ok, state} <- check_allows(state, msg),
         {:ok, state} <- check_seqno(state, msg) do
      {_ret, uas_t} =
        SIP.Transac.reply_req(msg, 200, "OK", [], state.totag, Map.keys(state.transactions))

      {:noreply, add_totag(state, nil) |> close_transaction(uas_t)}
    else
      {:notallowed, state} ->
        SIP.Transac.reply(transact_pid, 405, "Method not allowed", [], state.totag)
        {:noreply, state}

      {:out_of_order, state} ->
        SIP.Transac.reply(transact_pid, 500, "Out of order", [], state.totag)
        {:noreply, state}

      {:toomanytransactions, state} ->
        SIP.Transac.reply(transact_pid, 503, "Service Denied", [], state.totag)
        {:noreply, state}
    end
  end

  def handle_cast({:sipmsg, msg, transact_pid}, state) when is_req(msg) do
    in_dialog_request(state, msg, transact_pid)
  end

  # The ordinary in-dialog path, named so the clauses above can fall back into it
  # after deciding that what they matched is ordinary after all.
  defp in_dialog_request(state, msg, transact_pid) do
    Logger.debug(
      dialogpid: self(),
      module: __MODULE__,
      message: "Handing in-dialog SIP req #{msg.method}"
    )

    with {:ok, state} <- on_new_transaction(state, msg, transact_pid),
         {:ok, state} <- check_allows(state, msg),
         {:ok, state} <- check_seqno(state, msg),
         {:ok, state} <- check_session_interval(state, msg),
         {:ok, state} <- send_req_to_app(state, msg, transact_pid),
         {:ok, state} <- check_closing_transaction(state, msg, transact_pid) do
      {:noreply, arm_expiration_timer(state, msg) |> follow_flow(msg)}
    else
      {:notallowed, state} ->
        SIP.Transac.reply(transact_pid, 405, "Method not allowed", [], state.totag)
        {:noreply, state}

      {:out_of_order, state} ->
        SIP.Transac.reply(transact_pid, 500, "Out of order", [], state.totag)
        {:noreply, state}

      {{:interval_too_small, min_se}, state} ->
        SIP.Transac.reply(
          transact_pid,
          422,
          "Session Interval Too Small",
          SessionTimer.too_small_fields(min_se),
          state.totag
        )

        {:noreply, state}

      {:toomanytransactions, state} ->
        Logger.error(
          module: __MODULE__,
          dialogpid: self(),
          message: "Too many transactions open."
        )

        SIP.Transac.reply(transact_pid, 503, "Service Denied", [], state.totag)
        {:noreply, state}

      {:nonewtrans, state} ->
        # ACK, CANCEL do not create new transactions
        # - rc returned by on_new_transaction
        {:noreply, state}
    end
  end

  # Only a CLIENT transaction is reported AS A RESPONSE. A server transaction
  # that timed out has no response to deliver — the 408 went out to the far end,
  # it did not come back from one, and handing it up here would read as the
  # callee's answer. What the application is owed there is the end of its dialog,
  # which `end_on_unanswered_initial/2` decides. The keepalive
  # OPTIONS we send ourselves stay dialog-internal too — an unanswered one is
  # counted by SIP.DialogImpl.KeepAlive, which tears the dialog down after
  # several, and surfacing it here would put a 408 in the application's mailbox
  # for a request it never sent.
  # Through the same door as a response off the wire — which is what makes a
  # branch dying on timer B an ordinary branch failure: withheld while its
  # siblings are still ringing, aggregated with them, absorbed if it belongs to a
  # branch we had already cancelled.
  defp notify_transaction_timeout(state, req, transact_pid, module)
       when module in [SIP.ICT, SIP.NICT] do
    deliver_response(state, timeout_response(req), transact_pid)
  end

  defp notify_transaction_timeout(state, _req, _transact_pid, _module), do: state

  # A 408 the stack makes up for a request that was never answered (RFC 3261
  # §8.1.3.1). The message layer composes it, as it composes the 503 that a
  # request which could not be sent at all gets — same local notification, other
  # status (`SIP.Msg.Ops.local_response/3`).
  defp timeout_response(req), do: SIP.Msg.Ops.local_response(req, 408, "Request Timeout")

  defp adopts_totag?(%SIP.DialogImpl{forking: true}, rsp), do: rsp.response in 200..299
  defp adopts_totag?(_state, rsp), do: rsp.response < 300

  # ── Fork responses: what the application sees (design §3.3, RFC 3261 §16.7) ──

  # The single door responses leave by. Forking decides WHAT the application is
  # owed — a branch's own final, the whole rung's best, or nothing at all — and
  # the keepalive filter decides whether it is told anything.
  defp deliver_response(state, rsp, tid) do
    {state, delivery} = fork_delivery(state, rsp, tid)

    case delivery do
      :withhold ->
        state

      {:send, out} ->
        if KeepAlive.response?(state, rsp) do
          # A response to our own OPTIONS keepalive is dialog-internal: the peer
          # is alive, so reset the missed-keepalive counter and say nothing.
          %SIP.DialogImpl{state | missedkeepalive: 0}
        else
          send_to_app(state, {out.response, out, app_tid(state, tid), self()})
          state
        end
    end
  end

  # An unforked dialog has no branches and falls straight through to {:send, rsp},
  # which is what it has always done.
  defp fork_delivery(state, rsp, tid) do
    cond do
      # Our own BYE burying a late 2xx: what it answers is nobody's business.
      MapSet.member?(state.internal_trans, tid) ->
        {state, :withhold}

      MapSet.member?(state.fork_losers, tid) ->
        late_branch_response(state, rsp, tid)

      not Map.has_key?(state.branches, tid) ->
        {state, {:send, rsp}}

      # Provisionals go up from every branch as they are: a B2BUA collapses them
      # into its single inbound dialog (§3.2), and a 180 says something true
      # about the call even when another branch ends up winning it.
      rsp.response < 200 ->
        {state, {:send, rsp}}

      # The winner. Cancelling the rest is `adopt_winning_branch/2`, one layer
      # down, where the dialog also adopts the to-tag and the target.
      rsp.response in 200..299 ->
        {state, {:send, rsp}}

      # A global refusal ends the hunt on the spot (RFC 3261 §16.7): whatever is
      # still ringing is cancelled and the 6xx goes up as it stands.
      rsp.response >= 600 ->
        {cancel_losing_branches(state, tid), {:send, rsp}}

      true ->
        rest = Map.delete(state.branches, tid)

        if map_size(rest) == 0 do
          # The rung is over. With nothing withheld — the serial case, one live
          # branch — this is that branch's own final, verbatim; otherwise the
          # caller gets the best the rung produced.
          {%SIP.DialogImpl{state | branches: rest, fork_best: nil},
           {:send, best_final(state.fork_best, rsp)}}
        else
          {%SIP.DialogImpl{
             state
             | branches: rest,
               fork_best: best_final(state.fork_best, rsp)
           }, :withhold}
        end
    end
  end

  # A branch we cancelled speaking up. A provisional says nothing — it is still
  # winding down. A non-2xx final is the 487 our CANCEL asked for. A 2xx is the
  # race RFC 3261 §16.7 leaves to the UAC: the callee picked up as our CANCEL
  # crossed the network, and someone owes them an ACK and a BYE. A proxy cannot
  # do it (its caller does); a B2BUA must, and it stays invisible above.
  defp late_branch_response(state, rsp, tid) do
    cond do
      rsp.response < 200 ->
        {state, :withhold}

      rsp.response in 200..299 and match?([_, :INVITE], rsp.cseq) ->
        {state |> forget_loser(tid) |> bury_late_answer(rsp, tid), :withhold}

      true ->
        {forget_loser(state, tid), :withhold}
    end
  end

  defp forget_loser(state, tid),
    do: %SIP.DialogImpl{state | fork_losers: MapSet.delete(state.fork_losers, tid)}

  defp bury_late_answer(state, rsp, tid) do
    Logger.info(
      dialogpid: "#{inspect(self())}",
      module: __MODULE__,
      message: "Branch #{inspect(tid)} answered #{rsp.response} after losing the fork: ACK + BYE"
    )

    protect(fn -> SIP.Transac.ack_uac_transaction(tid) end)
    send_late_bye(state, rsp, tid)
  end

  # The BYE of a call we never told anyone about, so it is deliberately NOT a
  # dialog: nothing above knows this callee, nothing will ever send anything else
  # to them, and a second dialog process would only be there to be torn down. A
  # bare client transaction, its answer swallowed.
  defp send_late_bye(state, rsp, tid) do
    bye = late_bye_request(state, rsp, tid)
    state = %SIP.DialogImpl{state | cseq: state.cseq + 1}

    case SIP.Transac.start_uac_transaction(bye, 15) do
      {:ok, trans_pid, modmsg} ->
        %SIP.DialogImpl{state | internal_trans: MapSet.put(state.internal_trans, trans_pid)}
        |> add_transaction(trans_pid, modmsg, uac_module(modmsg))

      other ->
        Logger.warning(
          dialogpid: "#{inspect(self())}",
          module: __MODULE__,
          message: "Could not BYE a late 2xx: #{inspect(other)}"
        )

        state
    end
  end

  # Built from the INVITE we sent — same Call-ID, From and From-tag, next CSeq —
  # and from the late answer for everything that identifies the callee: their
  # To-tag, their Contact, their route set.
  defp late_bye_request(state, rsp, tid) do
    base =
      state.msg
      |> Map.merge(%{
        method: :BYE,
        ruri: late_target(state, rsp, tid),
        to: rsp.to,
        cseq: [state.cseq, :BYE],
        body: [],
        contentlength: 0
      })
      |> Map.delete(:contenttype)

    case Map.get(rsp, :recordroute) do
      rs when is_binary(rs) and rs != "" -> Map.put(base, :route, rs)
      [_ | _] = rs -> Map.put(base, :route, rs)
      _ -> Map.delete(base, :route)
    end
  end

  # Where that BYE goes: the Contact of the late 2xx (RFC 3261 §12.1.2) reached
  # over the flow the branch used. The Contact carries an identity and no
  # destination; the branch's request carries the RESOLVED one, which for a
  # registered contact behind NAT is the only address that works.
  defp late_target(state, rsp, tid) do
    branch_ruri =
      case Map.get(state.transactions, tid) do
        %{req: %{ruri: %SIP.Uri{} = ruri}} -> ruri
        _ -> state.msg.ruri
      end

    case Map.get(rsp, :contact) do
      %SIP.Uri{} = uri -> stamp_flow(uri, branch_ruri)
      [%SIP.Uri{} = uri | _] -> stamp_flow(uri, branch_ruri)
      _ -> branch_ruri
    end
  end

  defp stamp_flow(uri, %SIP.Uri{} = flow) do
    %SIP.Uri{
      uri
      | destip: flow.destip,
        destport: flow.destport,
        destproto: flow.destproto,
        tp_module: flow.tp_module,
        tp_pid: flow.tp_pid,
        tls_identity: flow.tls_identity,
        tls_identity_source: flow.tls_identity_source,
        net_side: flow.net_side
    }
  end

  # Which of two finals answers the caller better (RFC 3261 §16.7 step 6): a 6xx
  # first — a global refusal outranks anything a single device said — then the
  # lowest code, except among 4xx where the ones that ASK FOR SOMETHING
  # (credentials, a media type, an extension, another address) are preferred:
  # a caller can act on those, and cannot act on "486 Busy Here".
  @actionable_4xx [401, 407, 415, 420, 484]

  defp best_final(nil, rsp), do: rsp
  defp best_final(rsp, nil), do: rsp

  defp best_final(a, b) do
    cond do
      global?(a) and not global?(b) -> a
      global?(b) and not global?(a) -> b
      class_of(a) == 4 and class_of(b) == 4 -> best_4xx(a, b)
      a.response <= b.response -> a
      true -> b
    end
  end

  defp best_4xx(a, b) do
    cond do
      a.response in @actionable_4xx and b.response not in @actionable_4xx -> a
      b.response in @actionable_4xx and a.response not in @actionable_4xx -> b
      a.response <= b.response -> a
      true -> b
    end
  end

  defp global?(rsp), do: rsp.response >= 600
  defp class_of(rsp), do: div(rsp.response, 100)

  # Talking to a transaction that is, by construction, in a race with us: it may
  # already be gone, and its exit must not become the dialog's.
  defp protect(fun) do
    fun.()
  catch
    :exit, reason ->
      Logger.debug(module: __MODULE__, message: "transaction call failed: #{inspect(reason)}")
      :error
  end

  # A branch answered 2xx: it IS the dialog now. Cancel whatever else is still
  # ringing (RFC 3261 §16.7 / kamailio t_cancel_branches) and pin the winner's
  # target onto the initial request — `send_in_dialog_request/2` reads the
  # transport parameters off `state.msg.ruri`, so a BYE would otherwise be sent
  # to the first target tried rather than the one that answered.
  #
  # A no-op on an unforked dialog, where `branches` is empty.
  defp adopt_winning_branch(%SIP.DialogImpl{branches: b} = state, _winner) when map_size(b) == 0,
    do: state

  defp adopt_winning_branch(state, winner) do
    msg =
      case Map.get(state.branches, winner) do
        %SIP.Uri{} = target -> %{state.msg | ruri: target}
        _ -> state.msg
      end

    %SIP.DialogImpl{cancel_losing_branches(state, winner) | forking: false, msg: msg}
  end

  # CANCEL every branch but `keep` and remember them: a cancelled branch still
  # owes us a final (a 487, or the 2xx that crossed our CANCEL), and that final
  # is ours to absorb rather than the application's to read.
  defp cancel_losing_branches(state, keep) do
    losers = state.branches |> Map.keys() |> List.delete(keep)

    Enum.each(losers, fn pid ->
      Logger.debug(
        dialogpid: "#{inspect(self())}",
        module: __MODULE__,
        message: "Cancelling losing fork branch #{inspect(pid)}"
      )

      protect(fn -> SIP.Transac.cancel_uac_transaction(pid) end)
    end)

    %SIP.DialogImpl{
      state
      | branches: %{},
        fork_best: nil,
        fork_losers: Enum.into(losers, state.fork_losers)
    }
  end

  defp add_totag(state, totag) do
    if is_nil(state.totag) and not is_nil(totag) do
      totag =
        if state.direction == :inbound do
          SIP.Msg.Ops.generate_from_or_to_tag()
        else
          if totag == nil, do: raise("Response does not contain totag")
          totag
        end

      # Case when the dialog has been created by an outbound request
      # Get the to tag from the first answer
      Registry.register(Registry.SIPDialog, {state.fromtag, state.callid, totag}, :completedialog)
      %SIP.DialogImpl{state | totag: totag}
    else
      state
    end
  end

  # The 2xx that establishes an outbound dialog names its remote tag (RFC 3261
  # §12.1.2, §13.2.2.4) — even when an early dialog already took another one from a
  # 1xx. A callee may answer from a different leg than the one that rang: the
  # Microsoft PSTN hub sends its 180 with one To-tag and its 200 with another. Kept
  # on the 180's tag, the dialog was registered under a key no in-dialog request
  # would ever name: the hub's re-INVITE completing ICE got a 481, and the hub hung
  # up (Q.850 cause 95) eight seconds into the call, capture of 2026-10-19.
  #
  # Only while the dialog is not yet established: once it is, a 2xx (to a
  # re-INVITE) cannot move its tag.
  defp confirm_totag(%SIP.DialogImpl{direction: :outbound, totag: early} = state, totag)
       when is_binary(early) and is_binary(totag) and early != totag and
              state.state in [:initial, :uac_challenged] do
    Registry.unregister(Registry.SIPDialog, {state.fromtag, state.callid, early})
    Registry.register(Registry.SIPDialog, {state.fromtag, state.callid, totag}, :completedialog)

    Logger.info(
      dialogpid: "#{inspect(self())}",
      module: __MODULE__,
      message: "2xx from another To-tag than the early dialog's (#{early}): dialog now #{totag}"
    )

    %SIP.DialogImpl{state | totag: totag}
  end

  defp confirm_totag(state, totag), do: add_totag(state, totag)

  defp handle_UAS_response(state = %SIP.DialogImpl{direction: :outbound}, rsp, transact_pid)
       when state.state in [:initial, :uac_challenged] and rsp.response in 200..202 do
    Logger.debug(
      dialogpid: "#{inspect(self())}",
      module: __MODULE__,
      message: "Outbound dialog established"
    )

    # Learn the remote target (Contact) and route set (Record-Route) so that
    # subsequent in-dialog requests (BYE, re-INVITE…) can be routed correctly.
    %{
      state
      | state: :established,
        remotetarget: Map.get(rsp, :contact),
        routeset: Map.get(rsp, :recordroute)
    }
    |> adopt_winning_branch(transact_pid)
    |> SIP.Dialog.Events.transition(:confirmed)
  end

  defp handle_UAS_response(state, rsp, _transact_pid)
       when state.state == :initial and rsp.response in 300..399 do
    Logger.debug(
      dialogpid: "#{inspect(self())}",
      module: __MODULE__,
      message: "Redirected to #{contacts_to_string(rsp.contact)}"
    )

    %{state | state: :redirected}
  end

  # An auth challenge (401/407) on the initial request — or a *re-challenge*
  # while we are already authenticating — keeps the dialog open so the app can
  # (re)send the authenticated request. A second 401/407 is not a rejection:
  # it happens e.g. when an unauthenticated request is re-sent in parallel, and
  # must not tear the dialog down (otherwise the in-flight authenticated request
  # would lose its dialog).
  defp handle_UAS_response(state, rsp, _transact_pid)
       when state.state in [:initial, :uac_challenged] and rsp.response in [401, 407] do
    Logger.info(
      dialogpid: "#{inspect(self())}",
      module: __MODULE__,
      message: "challenged initial request with #{rsp.response}"
    )

    %{state | state: :uac_challenged}
  end

  # A branch of a hunt came back with a non-2xx final. That ends the BRANCH, not
  # the dialog: there may be another target to try, and the application decides
  # (it owns the target list and the retry policy — design §3.1). Terminating
  # here would take the dialog down before the application, which only learns of
  # the failure from the message we just sent it, could ask for the next branch.
  #
  # The application ends the hunt by closing the leg — its teardown does
  # (SIP.Session.B2bua.release_legs/1) — or wins it with a 2xx.
  defp handle_UAS_response(state = %SIP.DialogImpl{forking: true}, rsp, transact_pid)
       when state.state in [:initial, :uac_challenged] and rsp.response in 300..699 do
    Logger.info(
      dialogpid: "#{inspect(self())}",
      module: __MODULE__,
      message: "fork branch rejected with #{rsp.response}; dialog kept for the next target"
    )

    %SIP.DialogImpl{state | branches: Map.delete(state.branches, transact_pid)}
  end

  # The request that created the dialog was refused, so there is no dialog. Only
  # an OUTBOUND dialog can hear that: an inbound one was created by a request we
  # ANSWER, never one we send, so no response reaching this function can be about
  # its creation — it is about something we sent INTO it, and that ends the
  # transaction alone (§14.1: after a refused re-INVITE the session is exactly
  # what it was). Read the other way round, as it was, a browser's 488 to a
  # relayed re-offer terminated the caller's dialog mid-call.
  defp handle_UAS_response(state = %SIP.DialogImpl{direction: :outbound}, rsp, _transact_pid)
       when state.state in [:initial, :uac_challenged] and rsp.response in 400..699 do
    Logger.info(
      dialogpid: "#{inspect(self())}",
      module: __MODULE__,
      message: "initial request reject with code #{rsp.response}"
    )

    %{state | state: :terminated}
    |> SIP.Dialog.Events.ended(outbound_end_event(rsp.response))
  end

  defp handle_UAS_response(state = %SIP.DialogImpl{}, rsp, transact_pid)
       when state.state == :established and rsp.response in 300..399 do
    if transact_pid == state.closing_transaction do
      # Closing transaction was redirected. Need to resend a new req.
      Logger.debug(
        dialogpid: "#{inspect(self())}",
        module: __MODULE__,
        message: "Closing request redirected to #{contacts_to_string(rsp.contact)}"
      )

      %{state | state: :redirected, closing_transaction: nil}
    else
      %{state | state: :redirected}
    end
  end

  defp handle_UAS_response(state = %SIP.DialogImpl{}, rsp, transact_pid)
       when state.state == :established do
    cond do
      transact_pid == state.closing_transaction and rsp.response not in [401, 407] ->
        # The closing transaction has been completed. Kill the dialog
        Logger.debug(
          dialogpid: "#{inspect(self())}",
          module: __MODULE__,
          message: "Final dialog transaction completed by final anwswer #{rsp.response}"
        )

        %{state | state: :terminated} |> SIP.Dialog.Events.ended(:local_bye)

      # A challenged BYE has not closed anything: the far end wants it again,
      # authenticated. Still "closing", the dialog would refuse that second BYE as
      # a duplicate hangup, so the call could never be ended.
      transact_pid == state.closing_transaction ->
        %{state | closing_transaction: nil}

      rsp.response == 481 ->
        # RFC 3261 §12.2.1.2: whatever the request was, the far end has just said
        # it knows no such dialog. Ours cannot outlive that, and this is the one
        # reading of a non-2xx that is not a policy — hence here rather than in
        # each caller. A TIMEOUT is deliberately not treated the same way: the
        # keepalive counter (SIP.DialogImpl.KeepAlive) and the transport watch own
        # that question, and one lost packet is not a dialog that ended.
        Logger.info(
          dialogpid: "#{inspect(self())}",
          module: __MODULE__,
          message: "far end knows no such dialog (481 to #{inspect(rsp.cseq)})"
        )

        %{state | state: :terminated}

      true ->
        state
    end
  end

  defp handle_UAS_response(state, _rsp, _transact_pid) do
    state
  end

  # Why an outbound call attempt ended, as RFC 4235 §4.1.4 names it. A 487 is
  # the answer to the CANCEL we sent: the attempt was cancelled, not refused.
  defp outbound_end_event(408), do: :timeout
  defp outbound_end_event(487), do: :cancelled
  defp outbound_end_event(_code), do: :rejected

  # The dialog states in which the dialog goes on living. Anything else is a
  # dialog that has said its last word and must stop — the single reading of that
  # question, used by every path that ends a transaction.
  @live_states [:initial, :established, :redirected, :uac_challenged, :uas_challenged]

  # A client transaction ended with no final response — it timed out (timer B/F),
  # or it crashed. Both mean the same thing one layer up, so both land here.
  #
  # The synthetic 408 is then run through `handle_UAS_response/3`, exactly as a
  # 408 arriving off the wire would be. That is the whole point of synthesizing a
  # response rather than inventing a private failure path, and it was the one
  # thing the timeout handler did not do: it notified the application and left the
  # dialog in `:initial` for ever. A failed outbound INVITE therefore left its
  # dialog process alive for the full 1800 s expiration — one leaked dialog per
  # unanswered call, which for a B2BUA is one per failed leg.
  #
  # Routing it through that function also gets the fork case right for free: its
  # `forking: true` clause ends the BRANCH and keeps the dialog for the next
  # target, which is precisely what a hunt needs when a branch dies without
  # answering.
  defp unanswered_request(state, req, transact_pid, module) do
    state = report_unanswered(state, req, transact_pid, module)

    if state.state in @live_states do
      {:noreply, state}
    else
      # `state`, not the atom `:state` that stood here. terminate/2 was handed
      # an atom, `state.app` raised on it, and the dialog died of that error
      # instead of stopping — so the application was never sent
      # {:dialog_terminated, …} on the one path meant to end a dialog cleanly.
      {:stop, :normal, state}
    end
  end

  # The state half of the above, so a caller with several dead transactions to
  # report (a transport taking its whole flow down, R4/R5) can fold over them and
  # decide the dialog's fate once.
  defp report_unanswered(state, req, transact_pid, module) do
    state =
      notify_transaction_timeout(state, req, transact_pid, module)
      |> close_transaction(transact_pid)

    # A SERVER transaction that ends unanswered says nothing about the dialog:
    # it means the application never replied, and handle_UAS_response/3 reads
    # responses we RECEIVED. Leave the dialog alone — unless it carried the
    # request that would have created it.
    if client_transaction?(module) do
      handle_UAS_response(state, timeout_response(req), transact_pid)
      |> SessionTimer.on_refresh_outcome(timeout_response(req), transact_pid)
      |> end_on_unregister(req)
    else
      end_on_unanswered_initial(state, req)
    end
  end

  # The stack has just answered a final on the application's behalf, to the very
  # request that would have created this dialog. So there is no dialog — the same
  # reading handle_UAS_response/3 applies to an outbound one whose initial request
  # was refused — and `unanswered_request/4` above turns that into the one
  # {:dialog_terminated, …} the application is owed.
  #
  # Saying it is the point. The application is working for that caller, and the
  # only thing that stops it is hearing that the caller's INVITE is over: without
  # this, SBB.Call stayed in `proceeding` for its full ring timeout after the
  # transaction under it had died, nothing CANCELled the outbound leg, and the
  # callee's phone rang on for a call nobody could take (traffic of 2026-09-16).
  #
  # The CSeq pair tells the creating request from one received later, as in
  # establish_inbound/3, and for the same reason: an in-dialog request left
  # unanswered ends its transaction alone.
  defp end_on_unanswered_initial(
         state = %SIP.DialogImpl{direction: :inbound, msg: %{cseq: cseq}},
         %{cseq: cseq}
       )
       when state.state in [:initial, :uas_challenged] do
    Logger.info(
      dialogpid: "#{inspect(self())}",
      module: __MODULE__,
      message: "initial request answered by the stack; no dialog"
    )

    %SIP.DialogImpl{state | state: :terminated}
  end

  defp end_on_unanswered_initial(state, _req), do: state

  # An un-REGISTER we sent ourselves ends the dialog once its transaction is over,
  # answered or not — the registration is gone either way. It needs saying here
  # because a REGISTER dialog has no closing transaction for handle_UAS_response/3
  # to recognize (only a BYE sets one).
  #
  # Read through SIP.Msg.Ops so the header counts: this test used to look at the
  # Contact `expires` parameter alone, so our own `Expires: 0` un-REGISTER (no
  # parameter — the shape every real UA sends) read as "not an un-registration"
  # and left the dialog behind.
  defp end_on_unregister(state, req) do
    if req.method == :REGISTER and SIP.Msg.Ops.unregister?(req) do
      %SIP.DialogImpl{state | state: :terminated}
    else
      state
    end
  end

  # Our client transactions whose request was travelling over that flow.
  #
  # Matched on the request stored with each transaction, whose R-URI is the
  # RESOLVED one the transaction layer handed back — the branch table holds the
  # target as asked for, which may still be a name.
  defp transactions_on_flow(state, tp_module, ip, port) do
    Enum.filter(state.transactions, fn {_pid, %{req: req, module: module}} ->
      client_transaction?(module) and on_flow?(req, tp_module, ip, port)
    end)
  end

  defp on_flow?(%{ruri: %SIP.Uri{} = ruri}, tp_module, ip, port) do
    ruri.tp_module == tp_module and ruri.destip == ip and ruri.destport == port
  end

  defp on_flow?(_msg, _tp_module, _ip, _port), do: false

  # A REGISTER refresh may arrive over a different connection from the one that
  # created the dialog — a WSS client that reopens its socket before refreshing
  # is the ordinary case, not an edge one. The dialog's own flow is read off
  # `state.msg` (on_flow?/4 above), so unless it follows the last request we
  # accepted, the OLD connection dropping tears down a registration the client
  # has just renewed over the new one, and the registrar drops the binding with
  # it. Only the flow coordinates move; the rest of the initial request stays.
  defp follow_flow(state, %{method: :REGISTER, ruri: %SIP.Uri{} = ruri}),
    do: %SIP.DialogImpl{state | msg: Map.put(state.msg, :ruri, ruri)}

  defp follow_flow(state, _msg), do: state

  # Handle option keepalive timers: send an OPTIONS message or tear the dialog
  # down when the peer stopped answering (see SIP.DialogImpl.KeepAlive).
  @impl true
  def handle_info({:timeout, tref, :session_expired}, state) do
    SessionTimer.on_expired(state, tref)
  end

  def handle_info({:timeout, tref, :session_refresh}, state) do
    SessionTimer.on_refresh_due(state, tref)
  end

  def handle_info({:session_refresh, :now}, state) do
    SessionTimer.on_refresh_due(state, :now)
  end

  def handle_info(:session_refresh_failed, state) do
    SessionTimer.on_refresh_failed(state)
  end

  def handle_info({:timeout, _tref, :optionskeepalive}, state) do
    KeepAlive.on_timeout(state)
  end

  # Second half of `answer_nobody_awaits/2`: the 2xx has been ACKed, now end the
  # call nobody is in.
  def handle_info(:hang_up_unowned_dialog, state) do
    {_rc, state} = send_in_dialog_request(state, hangup_request())
    {:noreply, state}
  end

  # Invoked when a dialog receives a SIP response from an UAC transaction
  def handle_info({:response, rsp, transact_pid}, state) when is_resp(rsp) do
    case retry_interval_too_small(state, rsp, transact_pid) do
      {:retried, state} -> {:noreply, state}
      :none -> handle_response(state, rsp, transact_pid)
    end
  end

  # ----------------------- handling expiration timer ------------------------------

  #
  def handle_info({:timeout, _timerRef, :unregister}, state = %SIP.DialogImpl{}) do
    Logger.info(
      dialogpid: "#{inspect(self())}",
      module: __MODULE__,
      message: "Terminating REGISTER Dialog"
    )

    {:stop, :normal, state}
  end

  # The subscription's deadline. Whatever the scenario is doing — parked in a
  # state, gone, never written to end anything — the watcher is owed a last NOTIFY
  # saying the subscription is over (RFC 6665 §4.1.2.4), and the application is
  # owed its one termination event. Left to the script it would be forgotten in
  # three scripts out of four, and the subscription would leak on the far end
  # (design decision 4).
  def handle_info({:timeout, _timerRef, :subscribeexpire}, state = %SIP.DialogImpl{}) do
    Logger.info(
      dialogpid: "#{inspect(self())}",
      module: __MODULE__,
      message: subscription_expiry_message(state)
    )

    state |> finish_subscription(:timeout) |> close_after_subscription()
  end

  # The linger is over: the final NOTIFY has had 64*T1 to get through, which is all
  # a UDP transaction ever gets.
  def handle_info({:timeout, _timerRef, :subscription_linger}, state = %SIP.DialogImpl{}) do
    {:stop, :normal, state}
  end

  # A PUBLISH dialog has outlived its transaction. There is nothing left to
  # answer and nothing to tell anyone: the published state lives in the
  # collection, not here (plan decision 5).
  def handle_info({:timeout, _timerRef, :publishexpire}, state = %SIP.DialogImpl{}) do
    {:stop, :normal, state}
  end

  def handle_info({:timeout, _timerRef, :optionsexpire}, state = %SIP.DialogImpl{}) do
    {:stop, :normal, state}
  end

  # Half the granted lifetime: time to ask for it again.
  #
  # The dialog sends the refresh itself — it holds the Event, the `id`, the route
  # set and the lifetime that was granted, which is everything a refresh is. The
  # response surfaces like any other, because what to do about a refresh answered
  # 401 or 481 is a decision, and decisions are the scenario's.
  def handle_info({:timeout, _timerRef, :subscriberefresh}, state = %SIP.DialogImpl{}) do
    state = %SIP.DialogImpl{state | subscription_refresh_timer: nil}

    case {state.refresh_owner, state.subscription} do
      {_owner, nil} ->
        {:noreply, state}

      {:app, _sub} ->
        send_to_app(state, :subscription_refresh)
        {:noreply, state}

      {:dialog, _sub} ->
        {_rc, state} = send_in_dialog_request(state, subscribe_refresh_request(state))
        {:noreply, state}
    end
  end

  # The application of a REGISTER dialog is gone (see `bind_app/2`). Ending the
  # dialog is what lets the client's next REGISTER — same Call-ID — open a fresh
  # dialog and reach a live session. Kept alive, the dialog would forward it to a
  # dead pid and nobody would answer it: a 408 after Timer F (production,
  # 2026-09-26). It stops at once: there is no far end to hang up, and the
  # generic clause below would send a BYE on an `:established` REGISTER dialog.
  def handle_info(
        {:DOWN, ref, :process, app, reason},
        state = %SIP.DialogImpl{app_monitor: ref, app: app, msg: %{method: :REGISTER}}
      ) do
    Logger.info(
      dialogpid: "#{inspect(self())}",
      module: __MODULE__,
      message: "Terminating REGISTER Dialog: its application ended (#{inspect(reason)})"
    )

    {:stop, :normal, state}
  end

  def handle_info({:timeout, _timerRef, :registerexpire}, state = %SIP.DialogImpl{}) do
    Logger.info(
      dialogpid: "#{inspect(self())}",
      module: __MODULE__,
      message: "Terminating REGISTER Dialog because no refresh REGISTER recevied"
    )

    {:stop, :normal, state}
  end

  # ----------------------- transaction timers ------------------------------
  def handle_info(
        {:transaction_timeout, _timer, transact_pid, req, module},
        state = %SIP.DialogImpl{}
      )
      when is_pid(transact_pid) do
    # Tell the application before forgetting the transaction. RFC 3261 §17.1.1.2
    # and §8.1.3.1: a client transaction that times out informs the TU, which
    # treats it exactly as a 408 — so that is what the application is handed.
    #
    # Nothing was said at all until now: a request that got no answer left the
    # scenario waiting on its own `after` clause with no idea why, and a B2BUA
    # hunting an unreachable device never moved on to the next one. A synthetic
    # 408 also needs no new plumbing anywhere above: it flows through
    # `process_sip_reply`, `b2bua_forward_reply` and a hunt's retry-on list like
    # any other final.
    unanswered_request(state, req, transact_pid, module)
  end

  # A transaction of ours died. Trapping exits (see `trap_transaction_exits/0`)
  # is what turns the signal that used to kill this dialog outright — silently,
  # without running `terminate/2` — into something we can act on (design §14.4,
  # R1).
  #
  # A `:normal` exit is bookkeeping: the transaction finished (timer K, a final
  # response, a timeout that already sent `{:transaction_timeout, …}`) and
  # whatever had to be said has been said. A CRASH said nothing at all, and the
  # application is waiting on an answer that will now never come — so it gets the
  # same synthetic 408 an unanswered request gets, and for the same reason
  # (RFC 3261 §17.1.1.2: a client transaction that fails informs the TU, which
  # treats it as a 408). A hunt then walks to its next target, a scenario stops
  # waiting on its `after`, and none of it needs plumbing of its own.
  def handle_info({:EXIT, trans_pid, reason}, state = %SIP.DialogImpl{}) do
    case Map.get(state.transactions, trans_pid) do
      # Not ours, or already closed by the path that ended it.
      nil ->
        {:noreply, state}

      %{} when reason in [:normal, :shutdown] ->
        {:noreply, close_transaction(state, trans_pid)}

      %{req: req, module: module} ->
        Logger.warning(
          dialogpid: "#{inspect(self())}",
          module: __MODULE__,
          message:
            "#{inspect(module)} #{inspect(trans_pid)} carrying #{req.method} crashed " <>
              "(#{inspect(reason)}); reporting it as a 408"
        )

        unanswered_request(state, req, trans_pid, module)
    end
  end

  # The application bound to this dialog is gone (see `bind_app/2`). Whatever
  # killed it — a state that raised, a crash, an instance the pool reclaimed —
  # nothing will answer on this dialog any more, so it ends here rather than
  # collecting in-dialog transactions it can only reject.
  #
  # What "ending" owes the far end depends on what the dialog carries:
  #
  #   * a CALL that is established is hung up: RFC 3261 §15 makes the BYE the
  #     only way to end one, and the far end is otherwise left off-hook on a
  #     call nobody is in. The BYE is sent from
  #     `handle_info(:hang_up_unowned_dialog, …)`, the same one
  #     `answer_nobody_awaits/2` uses, and the dialog stops when that
  #     transaction ends;
  #   * a SUBSCRIPTION we notify that is still active gets its final NOTIFY,
  #     `deactivated` — RFC 6665 §4.2.2: the watcher may re-subscribe at once,
  #     and reaches a live notifier. Without it the watcher believes itself
  #     subscribed until the lifetime lapses;
  #   * anything else has no session to end. A BYE there is refused
  #     (`allows/1`), and a PUBLISH, a MESSAGE or an ended subscription is
  #     "established" only in that its request was answered 2xx
  #     (`establish_inbound/3`). What it may still owe is a request of ours in
  #     flight — the final NOTIFY above, or the one the subscription ending
  #     just sent — so the dialog lingers for that transaction's lifetime
  #     instead of stopping, which would kill it (`terminate/2`).
  def handle_info(
        {:DOWN, ref, :process, pid, reason},
        state = %SIP.DialogImpl{app_monitor: ref, app: pid}
      ) do
    # A request answered, then its script ending, is the normal life of every
    # dialog that carries no call: not worth a warning.
    level =
      if reason in [:normal, :shutdown] and not invite_dialog?(state),
        do: :info,
        else: :warning

    Logger.log(level,
      dialogpid: "#{inspect(self())}",
      module: __MODULE__,
      message: "Application #{inspect(pid)} is gone (#{inspect(reason)}); ending the dialog"
    )

    # Nobody is left to be told, and terminate/2 would send it to a dead pid.
    state = %SIP.DialogImpl{state | app: nil, app_monitor: nil}

    cond do
      invite_dialog?(state) and state.state == :established ->
        case pending_invite_transaction(state) do
          # The 2xx was answered while the application was still there, and the
          # ACK it owed never went out. It goes now, before the BYE.
          transact_pid when is_pid(transact_pid) ->
            {:noreply, ack_and_hang_up(state, transact_pid)}

          nil ->
            hang_up_orphaned_dialog(state)
        end

      active_notifier_subscription?(state) ->
        state |> finish_subscription(:deactivated) |> close_after_subscription()

      # A request of ours is still out there, and its answer is worth waiting
      # for. On a call leg, a 2xx that arrives now is ACKed and hung up by
      # `answer_nobody_awaits/2` — the very case that established "the dialog
      # outlives its application" — and anything else ends the dialog through
      # `handle_UAS_response/3` as it always did. Stopping here instead would
      # strand a callee that is about to pick up.
      pending_client_transaction?(state) ->
        if invite_dialog?(state),
          do: {:noreply, state},
          else: {:noreply, linger(state)}

      true ->
        {:stop, {:shutdown, :app_down}, state}
    end
  end

  # A connected transport is gone (design §14.4, R4/R5). Broadcast to every
  # dialog, so the first job is deciding whether it concerns us at all.
  #
  # One clause where there were three, one per protocol — they differed only in
  # the module they compared and the reason atom they invented (`:tcp_closed`,
  # `:tls_closed`, `:wss_closed`), which said which wire broke rather than what
  # happened to the call. `:transport_down` is the fact; the module is carried
  # alongside for whoever wants it.
  def handle_info({:transport_down, tp_module, dead_ip, dead_port}, state = %SIP.DialogImpl{}) do
    dead = transactions_on_flow(state, tp_module, dead_ip, dead_port)

    # Every request in flight on that connection has lost its answer. Reported as
    # the 408 it amounts to, which is what a hunt reads to move on and what the
    # application reads to stop waiting.
    state =
      Enum.reduce(dead, state, fn {pid, %{req: req, module: module}}, st ->
        report_unanswered(st, req, pid, module)
      end)

    cond do
      # R5 — a hunt was riding it: what died is the BRANCH, not the call. The
      # dialog stays so the next target can be armed at once, instead of the
      # search stalling until timer B (64×T1) noticed. This is what the old
      # per-protocol clauses could not do: they compared the closed connection to
      # `state.msg.ruri`, which stays the FIRST target until a branch wins, so a
      # disconnect under any later branch went unseen entirely.
      state.forking and dead != [] ->
        {:noreply, state}

      # Our own flow died, or what died took the dialog's last word with it.
      on_flow?(state.msg, tp_module, dead_ip, dead_port) or state.state not in @live_states ->
        # {:shutdown, reason} rather than a hand-rolled send: terminate/2 unwraps
        # it and delivers the ONE {:dialog_terminated, …} the application expects.
        # Doing both — announcing here and stopping — left a second, spurious
        # `:normal` notification in the mailbox, which a later state could match
        # against the OTHER leg's termination.
        {:stop, {:shutdown, :transport_down}, state}

      true ->
        {:noreply, state}
    end
  end

  # Anything else is logged and ignored rather than fatal.
  #
  # `use GenServer` provides such a fallback, but a module that defines its own
  # `handle_info/2` replaces it wholesale — so until now an unrecognized message
  # raised a FunctionClause and took the dialog with it. `SIP.Dialog.broadcast/1`
  # makes that a live hazard rather than a theoretical one: it sends to EVERY
  # dialog, so a message shape one of them does not know is a message that kills
  # all of them.
  def handle_info(msg, state) do
    Logger.debug(
      dialogpid: "#{inspect(self())}",
      module: __MODULE__,
      message: "Ignoring unexpected message #{inspect(msg)}"
    )

    {:noreply, state}
  end

  # ── 422 Session Interval Too Small, on a request we sent (RFC 4028 §7.3) ─────
  #
  # The far end wants a longer interval than we asked for: the request goes again,
  # asking for its Min-SE, and the 422 is nobody else's business. Handled here and
  # not by the application because the timer is the dialog's — a B2BUA relaying
  # this 422 would hand the CALLER a floor that belongs to the callee's leg.
  #
  # The retry is a new transaction, so it is filed under the old one's pid
  # (`trans_alias`): branches, the closing BYE and internal requests follow it.
  defp retry_interval_too_small(state, %{response: 422} = rsp, tid) do
    with %{req: sent} <- Map.get(state.transactions, tid),
         {:ok, req} <- SessionTimer.retry_request(sent, rsp) do
      # The Via of the refused attempt goes with it; the new transaction stamps
      # its own. The CSeq moves on: same request, asked differently, is a new one
      # (RFC 3261 §8.1.3.5 does the same after a 401).
      req =
        req
        |> Map.delete(:via)
        |> Map.put(:cseq, [state.cseq, req.method])

      initial? = state.state in [:initial, :uac_challenged] and req.method == :INVITE

      state = %SIP.DialogImpl{
        state
        | cseq: state.cseq + 1,
          msg: if(initial?, do: req, else: state.msg)
      }

      case SIP.Transac.start_uac_transaction(req, state.dialogtimeout) do
        {:ok, new_tid, modmsg} ->
          Logger.info(
            dialogpid: "#{inspect(self())}",
            module: __MODULE__,
            message:
              "#{req.method} refused 422 (Min-SE #{SIP.Msg.Ops.min_se(rsp)}): sent again " <>
                "with the interval the far end asks for"
          )

          state =
            state
            |> add_transaction(new_tid, modmsg, uac_module(modmsg))
            |> replace_transaction(tid, new_tid)
            |> close_transaction(tid)

          {:retried, %SIP.DialogImpl{state | msg: if(initial?, do: modmsg, else: state.msg)}}

        other ->
          Logger.warning(
            dialogpid: "#{inspect(self())}",
            module: __MODULE__,
            message: "Could not send the #{req.method} again after a 422: #{inspect(other)}"
          )

          :none
      end
    else
      _ -> :none
    end
  end

  defp retry_interval_too_small(_state, _rsp, _tid), do: :none

  # Everything the dialog knows a transaction by, moved to the one replacing it.
  # The alias is set before close_transaction/2 clears the old pid's own entry.
  defp replace_transaction(state, old, new) do
    move = fn
      map, key when is_map_key(map, key) -> map |> Map.put(new, map[key]) |> Map.delete(key)
      map, _key -> map
    end

    %SIP.DialogImpl{
      state
      | trans_alias: Map.put(state.trans_alias, new, app_tid(state, old)),
        branches: move.(state.branches, old),
        internal_trans:
          if(MapSet.member?(state.internal_trans, old),
            do: state.internal_trans |> MapSet.delete(old) |> MapSet.put(new),
            else: state.internal_trans
          ),
        closing_transaction:
          if(state.closing_transaction == old, do: new, else: state.closing_transaction)
    }
    |> SessionTimer.move_refresh(old, new)
  end

  # The description an INVITE or an UPDATE offers — a MESSAGE body is not one.
  defp offer_sdp(%{method: method} = req) when method in [:INVITE, :UPDATE],
    do: SIP.Msg.Ops.sdp_body(req)

  defp offer_sdp(_req), do: nil

  # The pid the application knows a transaction by, and back.
  defp app_tid(state, tid), do: Map.get(state.trans_alias, tid, tid)

  defp real_tid(state, tid) do
    Enum.find_value(state.trans_alias, tid, fn {real, known} -> if known == tid, do: real end)
  end

  defp handle_response(state, rsp, transact_pid) do
    state =
      if Map.has_key?(state.transactions, transact_pid) do
        {_rc, totag} = SIP.Uri.get_uri_param(rsp.to, "tag")

        # What the application is owed, decided in one place (`deliver_response/3`):
        # a keepalive answer is dialog-internal, and so is everything a fork
        # withholds or absorbs. The transaction is still cleaned up below either
        # way.
        state = deliver_response(state, rsp, transact_pid)

        # Only dialog-establishing responses set the dialog's remote tag:
        # provisional (1xx with a to-tag) for early dialogs and 2xx for confirmed
        # ones. Non-2xx final responses — notably 401/407 auth challenges — do not
        # create a dialog (RFC 3261 §12.1), so their To-tag must be ignored.
        # Otherwise the re-sent authenticated request would carry a bogus to-tag
        # and be rejected by the proxy as an orphan in-dialog request.
        # Which response is allowed to give the dialog its remote tag.
        #
        # Unforked: provisional (a 1xx with a tag — an early dialog) or 2xx, as
        # before. A non-2xx final creates no dialog (RFC 3261 §12.1), so its tag
        # must be ignored — otherwise a re-sent authenticated request carries a
        # bogus to-tag and the proxy rejects it as an orphan.
        #
        # Forked: only a 2xx. Every branch answers with a to-tag of its own, and
        # the single slot latches the FIRST one it is offered — so a 180 from a
        # branch that goes on to fail would take the tag the winning 2xx needs,
        # and every later in-dialog request would name a callee that never
        # answered.
        state =
          cond do
            not adopts_totag?(state, rsp) -> state
            rsp.response in 200..299 -> confirm_totag(state, totag)
            true -> add_totag(state, totag)
          end

        if rsp.response >= 200 do
          # The refresh outcome is read BEFORE the timer the 2xx states: arming
          # that one starts a fresh timer, with no refresh in flight.
          new_state =
            handle_UAS_response(state, rsp, transact_pid)
            |> SessionTimer.on_refresh_outcome(rsp, transact_pid)
            |> SessionTimer.on_uac_response(rsp)

          # Keep an INVITE client transaction alive after a 2xx so the application
          # can still ACK it (RFC 3261 §13.2.2.4); it is removed once the ACK is
          # sent. Every other final response terminates the transaction now.
          cond do
            # A re-INVITE we sent ourselves — a session refresh — is acknowledged
            # here: no application is waiting to ACK what it never sent.
            rsp.response < 300 and match?([_, :INVITE], rsp.cseq) and
                MapSet.member?(new_state.internal_trans, transact_pid) ->
              SIP.Transac.ack_uac_transaction(transact_pid)
              close_transaction(new_state, transact_pid)

            rsp.response < 300 and match?([_, :INVITE], rsp.cseq) ->
              answer_nobody_awaits(new_state, transact_pid)

            true ->
              close_transaction(new_state, transact_pid)
          end
        else
          # Provisional responses. RFC 4235 §3.7.1: a 1xx with a remote tag is an
          # early dialog, one without is merely proceeding; a 100 says nothing.
          cond do
            rsp.response == 100 -> state
            state.totag != nil -> SIP.Dialog.Events.transition(state, :early)
            true -> SIP.Dialog.Events.transition(state, :proceeding)
          end
        end
      else
        Logger.warning(
          dialogpid: "#{inspect(self())}",
          module: __MODULE__,
          message:
            "SIP response #{rsp.response} from a transaction #{inspect(transact_pid)} " <>
              "that is not attached to the dialog."
        )

        state
      end

    if state.state in @live_states do
      {:noreply, state}
    else
      Logger.info(
        dialogpid: "#{inspect(self())}",
        module: __MODULE__,
        message: "Terminating Dialog. Final state: #{state.state}"
      )

      {:stop, :normal, state}
    end
  end

  # Only a notifier has a final NOTIFY to send (`send_final_notify/2` is guarded
  # on the direction); a watcher reaching this deadline has simply outlived its
  # subscription, and a line saying otherwise sends the next reader looking for a
  # NOTIFY that was never meant to leave.
  defp subscription_expiry_message(%SIP.DialogImpl{direction: :inbound}),
    do: "Subscription expired; sending the final NOTIFY and terminating the dialog"

  defp subscription_expiry_message(_state),
    do: "Subscription expired; terminating the dialog"
end
