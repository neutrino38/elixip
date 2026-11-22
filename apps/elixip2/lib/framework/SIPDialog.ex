defmodule SIP.Dialog do
  @moduledoc "SIP module layer API"
  alias SIP.Transac
  require Logger
  require Registry
  require SIP.Uri
  import SIP.Msg.Ops

  @spec start() :: :error | :ok
  @doc "Start the dialog layer"
  def start() do
    # Create the registry
    case Registry.start_link(keys: :unique, name: Registry.SIPDialog) do
      {:ok, pid} ->
        Logger.info("SIP dialog layer started with PID #{inspect(pid)}")
        start_events_registry()

      {:error, {:already_started, _pid}} ->
        # Layer already running (e.g. started by a previous test module, or
        # supervised by an application that does not know the events registry):
        # treat as success
        start_events_registry()

      {code, _pid} ->
        Logger.error("SIP dialog layer failed to start with error #{code}")
        code
    end
  end

  defp start_events_registry() do
    case Registry.start_link(keys: :duplicate, name: SIP.Dialog.Events.registry()) do
      {:ok, _} -> :ok
      {:error, {:already_started, _}} -> :ok
    end
  end

  # Obtain the triplet that uniquely identify a dialog
  defp get_dialog_id(req) do
    {_code, fromtag} = SIP.Uri.get_uri_param(req.from, "tag")
    {_code, totag} = SIP.Uri.get_uri_param(req.to, "tag")
    {fromtag, req.callid, totag}
  end

  @doc """
  The key a REGISTER refresh can be recognised on, beside the dialog triplet.

  RFC 3261 §10.2 asks a UA to reuse its Call-ID across the registrations it sends
  to one registrar, and to raise its CSeq. It asks nothing of the From tag, and
  clients do mint a fresh one every time. So the triplet cannot match a refresh:
  the tag it leads with is exactly the part that varies. Without this key each
  refresh started a SECOND registrar session for the same binding, and the first
  one stayed live until its transport dropped ("client connection lost").

  The AOR is in the key because §10.2 also lets one client register several
  addresses of record under a single Call-ID: on the Call-ID alone, a second
  account's refresh would land in the first account's session.
  """
  @spec registration_id(map()) :: {:registration, binary(), binary()}
  def registration_id(req) do
    {:registration, req.callid, aor_of(req.to)}
  end

  # A header URI reaches this layer either parsed or still as the raw string it
  # arrived as, depending on how far the message got — `get_uri_param/2` takes
  # both for that reason, and so must this. An unparsable To keeps its raw form:
  # it is stable, which is all a registry key needs, and a To that malformed has
  # already been through the parser.
  defp aor_of(to) when is_binary(to) do
    case SIP.Uri.parse(to) do
      {:ok, uri} -> aor_of(uri)
      _ -> to
    end
  end

  defp aor_of(%SIP.Uri{} = to) do
    {:ok, aor} = to |> SIP.Uri.delete_param("tag") |> SIP.Uri.serialize_ruri()
    aor
  end

  # Only a REGISTER carries a registration key; anything else falls through to
  # the ordinary "no matching dialog" path.
  defp registration_lookup(%{method: :REGISTER} = req),
    do: Registry.lookup(Registry.SIPDialog, registration_id(req))

  defp registration_lookup(_req), do: []

  defp get_or_create_dialog_id(req) do
    get_or_create_dialog_id(req, get_dialog_id(req))
  end

  # Create call ID and add it to the request
  @spec get_or_create_dialog_id(map(), {binary(), nil, binary()}) :: tuple()
  defp get_or_create_dialog_id(req, {fromtag, nil, totag}) do
    callid = generate_from_or_to_tag()
    req = Map.put(req, :callid, callid)
    get_or_create_dialog_id(req, {fromtag, callid, totag})
  end

  # Create from TAG and add it the from URI
  defp get_or_create_dialog_id(req, {nil, callid, totag}) do
    fromtag = generate_from_or_to_tag()
    req = Map.put(req, :from, SIP.Uri.set_header_param(req.from, "tag", fromtag))
    get_or_create_dialog_id(req, {fromtag, callid, totag})
  end

  # At least from tag and callid are present, return them and end the recursion
  @spec get_or_create_dialog_id(map(), {binary(), binary(), binary()}) :: tuple()
  defp get_or_create_dialog_id(req, {fromtag, callid, totag})
       when is_binary(fromtag) and is_binary(callid) do
    {req, {fromtag, callid, totag}}
  end

  def dlgid2string({ftag, cid, nil}) do
    ftag <> "-" <> cid
  end

  def dlgid2string({ftag, cid, totag}) do
    ftag <> "-" <> cid <> "-" <> totag
  end

  # ---------------------- Public API ----------------------

  @doc """
  Start a dialog.

  Options:

    * `:tag` — event tag of the dialog (an atom). When set, every message the
      dialog delivers to its application process is wrapped as `{tag, msg}` —
      requests, responses, `:onnewdialog` and `:dialog_terminated` alike. This
      is how a B2BUA scenario tells its outbound leg's events apart from the
      inbound ones (design docs/design/DESIGN-FRAMEWORK.md#52-telling-the-legs-apart). Default `nil`:
      bare messages, the historical behaviour.

    * `:fork` — `true` when this request is the first branch of a hunt with more
      targets behind it. A non-2xx final then ends the BRANCH, not the dialog,
      so the caller can arm the next target (`fork_branch/2`). It has to be
      declared here rather than inferred from the first `fork_branch/2`: the
      first branch goes out with the dialog, and its failure would otherwise
      have torn the dialog down before anyone could ask for a second.

      A **list of targets** means the same thing and arms them as well: the rest
      of a parallel rung, sent from inside the dialog's `init/1`. Passing them
      here rather than calling `fork_branch/2` right after is not a shortcut —
      a branch armed from the outside races the first branch's own response, and
      a final arriving in between finds a rung of one and is relayed as the
      answer while the other phones are about to ring. Each extra branch is
      announced as `{:onnewbranch, :ok, transaction_pid}`.
  """
  @spec start_dialog(map(), integer(), :inbound | :outbound, boolean(), keyword()) ::
          {:error, any()} | {:ok, pid(), tuple()}
  def start_dialog(req, timeout, direction, debug, opts \\ [])
      when is_integer(timeout) and is_atom(req.method) do
    # Obtain or create the dialog id { fromtag, callid, totag } that identify the SIP dialog according to RFC 3261
    # Using the recusion and pattern matching
    {req2, dialog_id} = get_or_create_dialog_id(req)
    name = {:via, Registry, {Registry.SIPDialog, dialog_id, :cast}}
    tag = Keyword.get(opts, :tag)
    forking = Keyword.get(opts, :fork, false)
    remote_aor = Keyword.get(opts, :remote_aor)
    dialog_params = {req2, direction, self(), timeout, debug, dialog_id, tag, forking, remote_aor}

    case GenServer.start(SIP.DialogImpl, dialog_params, name: name) do
      {:ok, dlg_pid} ->
        # Cause deadlock -- why ?
        # The GenServer.call() times out and caused the caller process to terminate.
        # As if the GenServer was not ready to process request at ths point
        # dialog_id = GenServer.call(dlg_pid, :getdialogid)
        Logger.info(
          dialogpid: "#{inspect(dlg_pid)}",
          module: __MODULE__,
          message: "Created dialog #{inspect(dialog_id)}."
        )

        {:ok, dlg_pid, dialog_id}

      # Application rejected the request in DialogImpl.init/1 (nominal refusal,
      # not a failure): propagate the reject tuple verbatim. process_incoming_request
      # turns it into the requested SIP status. Logged at info, not error.
      {:error, {:reject, code, reason, fields, totag}} ->
        Logger.info(
          module: __MODULE__,
          message: "Dialog creation rejected by app: #{code} #{reason}."
        )

        {:error, {:reject, code, reason, fields, totag}}

      {:error, err} when is_exception(err) ->
        Logger.error(module: __MODULE__, message: "Failed to create dialog: exception raised")
        Logger.error(Exception.format(:error, err))
        :error

      {:error, err} ->
        Logger.error(module: __MODULE__, message: "Failed to create dialog: #{inspect(err)}.")
        {:error, err}

      _ ->
        Logger.error(module: __MODULE__, message: "Failed to create dialog.")
        :error
    end
  end

  @spec start_dialog_with_template(any(), any()) :: :ok
  def start_dialog_with_template(_req, _timeout, _direction \\ :outbound, _debug \\ false) do
    :ok
  end

  # transact_id is nil when the request created no server transaction (the ACK of
  # a 2xx, RFC 3261 §17.2.3, routed straight to the dialog by the transport).
  @spec process_incoming_request(map(), pid() | nil, boolean()) ::
          {:error, any()} | {:ok, pid()} | atom() | {any, any}
  def process_incoming_request(req, transact_id, debug) when is_req(req) do
    {req2, dialog_id} = get_or_create_dialog_id(req)

    # A request received in-dialog carries the tags in the opposite order to how
    # a dialog we initiated (UAC) is registered: its To-tag is our local tag and
    # its From-tag is the remote tag. Look the dialog up with both orderings
    # before concluding that there is no matching dialog (RFC 3261 §12.2.2).
    matches =
      Registry.lookup(Registry.SIPDialog, dialog_id) ++
        Registry.lookup(Registry.SIPDialog, swap_dialog_id(dialog_id)) ++
        early_notify_lookup(req2, dialog_id)

    case matches do
      # No such dialog - create it if the request
      [] ->
        cond do
          # An ACK is never answered (RFC 3261 §17.1.1.3), so a dialog that is gone
          # gets silence, not a 481.
          req.method == :ACK ->
            :nomatchingdialog

          # RFC 3261 §12.2.2 — a request carrying a To tag claims to belong to an
          # established dialog. When none matches, the answer is 481, whatever the
          # method, and no dialog is created for it.
          #
          # Without this, an OPTIONS keepalive arriving after its dialog expired was
          # taken for a brand-new dialog: SIP.Session.ConfigRegistry.dispatch/3 has
          # no clause for :OPTIONS, so it raised a function_clause, the dialog died
          # in init/1 and the peer was told "403 Denied" — for a request that was
          # perfectly valid until its registration lapsed.
          in_dialog_request?(dialog_id) ->
            {:error, {481, "Call/Transaction Does Not Exist", dialog_id}}

          # A capability query / liveness ping (RFC 3261 §11.2). Answered here, by the
          # module the application registered (SIP.Session.Options), and WITHOUT
          # creating a dialog: an OPTIONS is not dialog-forming (§12.1), and the
          # dialog this used to create lived 60 s — one lingering process per ping
          # from a monitoring proxy.
          #
          # The exception is an OPTIONS the application serves itself (`:dispatch`):
          # it gets a short dialog of its own, see SIP.Session.Options.
          req.method == :OPTIONS ->
            case SIP.Session.ConfigRegistry.dispatch_options(req2, transact_id) do
              {:reply, code, reason, fields} -> {:answered, code, reason, fields}
              :dispatch -> start_inbound_dialog(req2, 32, debug, dialog_id)
            end

          # A REGISTER no triplet matched may still refresh a registration we
          # already hold (see registration_id/1). It belongs to that dialog: the
          # registrar session waiting on it is the one that owns the binding.
          true ->
            case registration_lookup(req2) do
              [{dialog_pid, _value} | _] ->
                GenServer.cast(dialog_pid, {:sipmsg, req2, transact_id})
                {:ok, dialog_pid, dialog_id}

              [] ->
                start_new_dialog_for(req2, dialog_id, debug)
            end
        end

      # Found a matching dialog.Forward the SIP msg to it
      # We do not use dispatch because we have already looked up the transaction list
      # Note that lookup() should always return a single transaction here

      [{dialog_pid, _value} | _] ->
        GenServer.cast(dialog_pid, {:sipmsg, req2, transact_id})
        {:ok, dialog_pid, dialog_id}
    end
  end

  # A request bearing a To tag was sent inside a dialog (only an initial request
  # has none — get_or_create_dialog_id/1 fills in a missing Call-ID or From-tag,
  # never a To tag).
  defp in_dialog_request?({_fromtag, _callid, totag}), do: not is_nil(totag)

  # Initial (out-of-dialog) request: create the dialog its method calls for.
  # (:OPTIONS is absent on purpose — it is answered above, with a dialog only when
  # the application asked for one.)
  defp start_new_dialog_for(req, dialog_id, debug) do
    case req.method do
      :INVITE ->
        # todo, add a timeout global parameter
        start_inbound_dialog(req, 1800, debug, dialog_id)

      :MESSAGE ->
        start_inbound_dialog(req, 60, debug, dialog_id)

      :PRACK ->
        # to add error log - PRACK should be in dialog
        :nomatchingdialog

      # A PUBLISH is one transaction and nothing else (RFC 3903): its entity-tag
      # lifecycle is the collection's state, not the instance's, and the instance
      # is gone long before the refresh arrives (plan decision 5). 64*T1 is the
      # lifetime of the server transaction under it — the dialog has no reason to
      # outlive that, and the 600 s it used to get was 600 s of leaked process per
      # published state.
      :PUBLISH ->
        start_inbound_dialog(req, 32, debug, dialog_id)

      # The 600 s here is only the transaction timeout of a request this dialog may
      # send out; what bounds the dialog itself is the expiration timer, and
      # `SIP.DialogImpl.arm_expiration_timer/2` arms it on the lifetime the
      # SUBSCRIBE asks for — then again on the one the notifier GRANTS, through
      # `set_subscription/2`.
      m when m in [:REGISTER, :SUBSCRIBE] ->
        start_inbound_dialog(req, 600, debug, dialog_id)

      m when m in [:REFER, :CANCEL, :UPDATE, :BYE] ->
        # In-dialog-only request with no matching dialog: answer 481. Do NOT use
        # SIP.Transac.reply/3 here — this function runs inside the server
        # transaction process (via process_UAS_request), so a GenServer.call on
        # transact_id would be a call to self. Returning the error tuple lets
        # process_UAS_request send the response on its own transaction. (Such a
        # request normally carries a To tag and is already answered 481 by the
        # caller; this covers the ones that arrive without one.)
        {:error, {481, "Call/Transaction Does Not Exist", dialog_id}}

      _ ->
        {:error, {500, "Unsupported request", dialog_id}}
    end
  end

  # Create an inbound dialog and, when the app rejected it in DialogImpl.init/1,
  # map the {:reject, code, reason, fields, totag} error to the {:error, {code,
  # reason, fields, dialog_id}} shape that process_UAS_request turns into a SIP
  # response on the server transaction (registrar quota → 503, UAS domain control
  # → 604, presence dispatch → 489 with its Allow-Events, …).
  # Any other start_dialog outcome (including generic errors → 403) is unchanged.
  defp start_inbound_dialog(req, timeout, debug, {fromtag, callid, _totag}) do
    case start_dialog(req, timeout, :inbound, debug) do
      {:error, {:reject, code, reason, fields, totag}} ->
        {:error, {code, reason, fields, {fromtag, callid, totag}}}

      other ->
        other
    end
  end

  # Swap the from/to tags of a dialog id. Used to match an in-dialog request
  # received on a dialog we initiated, where the tag roles are reversed.
  defp swap_dialog_id({fromtag, callid, totag}), do: {totag, callid, fromtag}

  @doc false
  # The NOTIFY that overtakes the 200 to its own SUBSCRIBE.
  #
  # RFC 6665 §4.2.1.2 has the notifier send the 2xx *before* the first NOTIFY, and
  # UDP reorders anyway — so the first NOTIFY of a subscription routinely arrives
  # while the watcher's dialog is still registered `{fromtag, callid, nil}`, its
  # remote tag unknown. Neither the triplet nor its swap can match that: both name
  # a To tag the dialog has never heard of. It was answered **481**, the notifier
  # gave up, and the subscription was established on one side only.
  #
  # The stable key is Call-ID plus OUR OWN tag — which a NOTIFY carries on its To,
  # since we are the To of a dialog we initiated. The dialog then adopts the tag
  # the NOTIFY brought (`SIP.DialogImpl.handle_cast/2`), exactly as it would have
  # adopted the 2xx's.
  #
  # NOTIFY only, and only for a request that names no dialog we know: a request
  # carrying a To tag belongs to an established dialog or to nothing (§12.2.2), and
  # widening this to other methods would let any request into a half-open dialog.
  defp early_notify_lookup(%{method: :NOTIFY}, {_fromtag, callid, totag})
       when is_binary(totag) do
    Registry.lookup(Registry.SIPDialog, {totag, callid, nil})
  end

  defp early_notify_lookup(_req, _dialog_id), do: []

  @doc """
  Reply to an in dialog request.

  A scenario replies through the instrumented `SIP.Session.*` helpers instead
  (`SIP.Session.Registrar.reply/6`, the `reply_*` macros); this layer records
  nothing.
  """
  def reply(dialog_id, req, resp_code, reason, upd_fields)
      when is_pid(dialog_id) and is_req(req) do
    GenServer.call(dialog_id, {:replyreq, req, resp_code, reason, upd_fields})
  end

  @doc """
  Send a new in-dialog request out. On success returns `{ :ok, transaction_pid }`
  where `transaction_pid` is the freshly created UAC transaction (usable to ACK or
  CANCEL the request). On failure returns the bare error code (e.g.
  `:methodnotallowed`, `:toomanytransactions`, or a transport error code).
  """
  def new_request(dialog_pid, req) when is_pid(dialog_pid) and is_req(req) do
    GenServer.call(dialog_pid, {:newreq, req})
  end

  @doc """
  Send this dialog's **initial** request to one more target, as another branch of
  the same dialog (RFC 3261 §16.6, the kamailio TM model — design
  docs/design/DESIGN-FRAMEWORK.md#55-forking-the-kamailio-tm-model).

  Call-ID, From tag and CSeq are shared with the branches already sent; only the
  Request-URI differs, and the client transaction mints a fresh Via branch. The
  first branch to answer 2xx becomes the dialog and the others are CANCELled;
  until then a non-2xx final ends only that branch, so the caller can arm the
  next target.

  Returns `{:ok, transaction_pid}`, or `{:error, reason}` — notably
  `:already_established` once a branch has won, since there is then nothing left
  to hunt.

  A **list** of targets is a parallel rung and is armed in one go, answering
  `{:ok, [transaction_pid]}`. That atomicity is the point: branches armed one
  call at a time race their own first response, and a final arriving in between
  finds a rung of one and is read as the rung's answer. `{:error, reason}` comes
  back only when not one of them could be armed.

  Who calls it: the session layer, which owns the target list and the retry
  policy (`%SIP.B2bua.Peer{}`). This layer owns only the branch set.

  ## `body:` — the same request, asked differently (§7.5)

  `fork_branch(pid, targets, body: sdp)` replaces the initial request's body for
  this branch set and **every one armed after it**, and bumps the CSeq while
  doing so. It is what an offer-profile fallback is made of: the same targets,
  offered another media profile because they refused the first.

  The CSeq bump is not a detail. Branches share a CSeq because they are one
  request asked of several places; two *different* bodies under one CSeq are two
  different requests, and RFC 3261 §8.2.2.2 has a name for the second one — a
  merged request, answered `482 Loop Detected`. The refusal we are reacting to
  has just been ACKed, so the callee's server transaction is still alive (timer I
  on UDP), which is precisely the window §8.2.2.2 covers.

  ## `authorization:` — the same request, authenticated

  `fork_branch(pid, target, authorization: {:proxyauthorization, params})` re-sends
  the initial request to `target` with that header, after a 401/407 from it. The
  CSeq moves on (RFC 3261 §22.2: an authenticated resubmission is a new request),
  but the header goes on **this branch only**: the next target has its own realm
  and its own nonce, and an answer meant for another one is noise to it.

  Without `body:` or `authorization:` nothing is re-stamped and a branch is
  exactly what it was.
  """
  @spec fork_branch(pid(), SIP.Uri.t() | [SIP.Uri.t()], keyword()) ::
          {:ok, pid()} | {:ok, [pid()]} | {:error, any()}
  def fork_branch(dialog_pid, target, opts \\ []) when is_pid(dialog_pid) and is_list(opts) do
    GenServer.call(dialog_pid, {:fork_branch, target, opts})
  end

  @doc """
  The Request-URI `req` will carry once this dialog sends it in-dialog: the remote
  target learnt from the far end's Contact, or the request's own before there is
  one. What a digest answering a challenge to that request is computed over.
  """
  @spec in_dialog_ruri(pid(), map()) :: term()
  def in_dialog_ruri(dialog_pid, req) when is_pid(dialog_pid) and is_req(req) do
    GenServer.call(dialog_pid, {:in_dialog_ruri, req})
  end

  @spec challenge(pid(), map(), 401 | 407, any()) :: any()
  def challenge(dialog_pid, req, resp_code, realm) when resp_code in [401, 407] and is_req(req) do
    reply(dialog_pid, req, resp_code, nil, realm)
  end

  @doc "Cancel a request"
  @spec cancel(pid(), pid()) :: any()
  def cancel(dialog_pid, transac_pid) when is_pid(dialog_pid) do
    GenServer.call(dialog_pid, {:cancel, transac_pid})
  end

  @doc """
  ACK an INVITE SIP request.
  """
  @spec ack(pid() | map(), pid()) :: any()
  def ack(dialog_pid, req) when is_req(req) when req.method in [:INVITE] do
    case Transac.get_transaction_pid(req) do
      :invalid_transaction -> :invalid_transaction
      ctrans_pid when is_pid(ctrans_pid) -> ack(dialog_pid, ctrans_pid)
    end
  end

  def ack(dialog_pid, transac_pid) when is_pid(dialog_pid) do
    GenServer.call(dialog_pid, {:ack, transac_pid})
  end

  @doc """
  ACK the 2xx `dialog_pid` is still holding an INVITE client transaction for, if
  there is one. `:ok` when it did, `:none` when nothing was owed — quietly either
  way, since "already acknowledged" is the ordinary case.

  For the caller that has to end a call without knowing whether the ACK went out:
  a BYE only ends an *established* dialog (RFC 3261 §15), and one whose 2xx the
  far end is still retransmitting is not established as far as it is concerned.
  """
  @spec ack_pending_invite(pid()) :: :ok | :none
  def ack_pending_invite(dialog_pid) when is_pid(dialog_pid) do
    GenServer.call(dialog_pid, :ack_pending_invite)
  end

  @doc """
  Is this dialog established — has the request that created it been answered 2xx?

  The question a caller about to hang up has to ask, since a BYE only ends an
  established dialog (RFC 3261 §15). Ask it here rather than deriving it from the
  dialog id: an inbound dialog generates its To tag when it is created, so the
  triplet is complete while the phone is still ringing.
  """
  @spec established?(pid()) :: boolean()
  def established?(dialog_pid) when is_pid(dialog_pid) do
    GenServer.call(dialog_pid, :established?)
  end

  @doc """
  Stamp `dialog_pid` with the AOR of a served domain its far end is **proven**
  to be — proven by the caller, which is the module that authenticated the far
  end or resolved its bindings, never a header read off the dialog. From then
  on the dialog's call state is pushed to `SIP.Dialog.Events` subscribers,
  starting with its current one. Also an option of `start_dialog/5`.

  `nil` clears the stamp: the dialog stops being reported under any AOR. A hunt
  whose targets belong to different AORs uses this between attempts — each
  attempt replaces the previous stamp.
  """
  @spec set_remote_aor(pid(), SIP.Uri.t() | nil) :: :ok
  def set_remote_aor(dialog_pid, aor)
      when is_pid(dialog_pid) and (is_nil(aor) or is_struct(aor, SIP.Uri)) do
    GenServer.call(dialog_pid, {:set_remote_aor, aor})
  end

  @doc """
  Publish `host` in our Contact on this dialog, in place of the bound address and
  without a port — for a far end that identifies us by name (Teams Direct Routing
  finds the SBC by the FQDN of the Contact). From then on every 2xx the dialog
  answers and every request it sends carry it; `nil` goes back to the address.

  The inbound counterpart of `%SIP.B2bua.Peer{contact_host:}`: on a dialog the far
  end opened, nothing we sent chose the name, so whoever recognised the far end
  sets it here — before the 2xx, which is what the far end reads it from.
  """
  @spec set_contact_host(pid(), String.t() | nil) :: :ok | {:error, :no_initial_request}
  def set_contact_host(dialog_pid, host)
      when is_pid(dialog_pid) and (is_binary(host) or is_nil(host)) do
    GenServer.call(dialog_pid, {:set_contact_host, host})
  end

  @doc "The dialog's call state as `SIP.Dialog.Events` pushes it, read on demand."
  @spec info(pid()) :: map()
  def info(dialog_pid) when is_pid(dialog_pid), do: GenServer.call(dialog_pid, :info)

  @doc """
  End `dialog_pid` now, stating why: its application receives the one
  `{:dialog_terminated, dialog_pid, reason}` the contract promises, with `reason`
  verbatim.

  For the dialogs nothing else can end. A call dialog is ended by the BYE the
  application sends through it, and a REGISTER dialog by its expiration timer or
  by the flow under it dropping — but a REGISTER dialog the registrar has
  *superseded* (the same binding re-registered by another Call-ID, which is what a
  client re-enabling its account produces) is stale with no event of its own to
  notice it. Without this it sat there for a full registration lifetime, with a
  scenario instance still riding it.

  Asynchronous on purpose: the caller is often a module holding a store (the
  registrar), which must not block on a foreign process — and a `cast` to a dialog
  that already died is a no-op, which is exactly the right answer here.
  """
  @spec terminate(pid(), atom()) :: :ok
  def terminate(dialog_pid, reason) when is_pid(dialog_pid) and is_atom(reason) do
    GenServer.cast(dialog_pid, {:terminate, reason})
  end

  @doc """
  Let the dialog layer send the periodic OPTIONS keepalives (NAT / connection
  liveness) on this REGISTER dialog, and tear it down after several unanswered ones.

  Returns `{:error, :app_driven}` when the application already drives the OPTIONS
  itself: the two are exclusive. Running both sent two OPTIONS per period and left
  the spare response in the application's mailbox, where every later state read the
  previous request's answer.
  """
  @spec start_options_keepalive(atom() | pid()) :: any()
  def start_options_keepalive(dialog_pid) do
    GenServer.call(dialog_pid, :option_keepalive)
  end

  @doc """
  Announce that the application sends the OPTIONS keepalives itself: the dialog
  stands down and a later `start_options_keepalive/1` on it declines. Call it before
  the first OPTIONS, so the two never overlap.
  """
  @spec app_drives_keepalive(pid()) :: :ok
  def app_drives_keepalive(dialog_pid) when is_pid(dialog_pid) do
    GenServer.call(dialog_pid, :app_drives_keepalive)
  end

  @doc """
  Hand `dialog_pid` the subscription it carries, and let it take over its end.

  What the dialog does with it, and what no other layer can do (design decision 1
  — the state lives in the session layer, the **timers** live in the dialog):

    * fills the columns only it knows — both tags, the CSeqs, the route set, the
      remote Contact and our own — and answers the completed `%SIP.Subscription{}`;
    * re-arms the expiration timer on the lifetime that was **granted**, which is
      not necessarily the one the SUBSCRIBE asked for;
    * from then on answers every inbound NOTIFY 200 by itself, refreshes the
      subscription (watcher side) at half that lifetime, and sends the final
      NOTIFY when the lifetime lapses.

  Called by `SIP.Session.Notifier.accept_subscription/1` on the notifier side and
  by `SIP.Session.SubscribeUAC.process_subscribe_reply/3` on the watcher's.
  """
  @spec set_subscription(pid(), SIP.Subscription.t()) ::
          {:ok, SIP.Subscription.t()} | {:error, any()}
  def set_subscription(dialog_pid, %SIP.Subscription{} = sub) when is_pid(dialog_pid) do
    GenServer.call(dialog_pid, {:set_subscription, sub})
  end

  @doc """
  Re-arm this dialog's expiration timer on `seconds`.

  For the lifetime that is negotiated rather than requested: a notifier may grant
  less than it was asked for, and the dialog armed from the request would then
  outlive the subscription it carries. `set_subscription/2` calls it; a caller
  that only wants to move the deadline may call it directly.
  """
  @spec set_expiration(pid(), non_neg_integer()) :: :ok | {:error, any()}
  def set_expiration(dialog_pid, seconds) when is_pid(dialog_pid) and is_integer(seconds) do
    GenServer.call(dialog_pid, {:set_expiration, seconds})
  end

  @doc """
  Send a NOTIFY carrying the current state of this dialog's subscription.

  The dialog composes it — `Event`, `Subscription-State: active;expires=<what is
  left>`, the Contact of the transport actually used — because those are answers
  it alone holds, and because a scenario that had to write them would write them
  differently in every script. Its 2xx is absorbed here and never reaches the
  application: a NOTIFY is the framework's request, not the scenario's.
  """
  @spec send_notify(pid(), binary(), binary() | nil) :: :ok | {:error, any()}
  def send_notify(dialog_pid, body, content_type) when is_pid(dialog_pid) do
    GenServer.call(dialog_pid, {:send_notify, body, content_type})
  end

  @doc """
  End the subscription this dialog carries, stating an RFC 6665 §4.1.3 reason.

  The final NOTIFY goes out (`Subscription-State: terminated;reason=<reason>`), the
  application is handed its one `{:subscription_terminated, ref, reason}`, and the
  dialog stops. Exactly once, whichever of the two ways a subscription ends took
  us here — this call, or the expiration timer.
  """
  @spec end_subscription(pid(), atom()) :: :ok | {:error, any()}
  def end_subscription(dialog_pid, reason) when is_pid(dialog_pid) and is_atom(reason) do
    GenServer.call(dialog_pid, {:end_subscription, reason})
  end

  @doc """
  Announce that the application refreshes the subscription itself: the dialog
  stands down and delivers `:subscription_refresh` at half the granted lifetime
  instead of sending the SUBSCRIBE.

  Symmetric with `app_drives_keepalive/1`, and exclusive with the dialog's own
  refresh for the same reason: two refreshes per period put a spare response in
  the application's mailbox, where every later state reads the previous request's
  answer.
  """
  @spec app_drives_refresh(pid()) :: :ok
  def app_drives_refresh(dialog_pid) when is_pid(dialog_pid) do
    GenServer.call(dialog_pid, :app_drives_refresh)
  end

  def broadcast(msg_to_send) do
    # récupérer l'ensemble des PID
    pids = Registry.select(Registry.SIPDialog, [{{:_, :"$1", :_}, [], [:"$1"]}])

    for pid <- pids do
      send(pid, msg_to_send)
    end
  end

  def dump() do
    for {k, p, _} <-
          Registry.select(Registry.SIPDialog, [
            {{:"$1", :"$2", :"$3"}, [], [{{:"$1", :"$2", :"$3"}}]}
          ]) do
      Logger.debug("callid: #{inspect(k)} -> #{inspect(p)}")
    end
  end

  @doc """
  Every dialog process this node holds, once each — what a module resyncing
  against the live dialogs walks, `info/1` on each (a REGISTER dialog is
  registered twice, under its triplet and under its registration).
  """
  @spec pids() :: [pid()]
  def pids() do
    Registry.SIPDialog
    |> Registry.select([{{:_, :"$1", :_}, [], [:"$1"]}])
    |> Enum.uniq()
  end

  # check_nonce/2 is gone with the per-dialog nonce map: a nonce carries its own
  # proof now, so validate it directly with SIP.Auth.Nonce.validate/3 — no dialog
  # round trip, and it also works across dialogs/nodes (design §7.5).

  @doc "Start sending OPTIONS keepalive - only available for REGISTER dialog"
  def start_keepalive(dialog_pid) when is_pid(dialog_pid) do
    GenServer.call(dialog_pid, :start_keepalive)
  end

  @doc "Stopn sending keepalive"
  def stop_keepalive(dialog_pid) when is_pid(dialog_pid) do
    GenServer.call(dialog_pid, :stop_keepalive)
  end
end
