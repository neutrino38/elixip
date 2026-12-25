# Route ";unittest=1" R-URIs to the mockup transport (see SIP.Transport.Selector
# and test/support/transport_mockup.ex).
Application.put_env(:elixip2, :unittest_transport, SIP.Test.Transport.Mockup)

# Several suites load the same operator scenario file (scenarios/*.exs) more
# than once in one VM — reloading a script is exactly the behaviour under test,
# and the second load is not a bug. Silence the "redefining module" warnings
# that this intentional reload produces, without touching the loader itself.
Code.compiler_options(ignore_module_conflict: true)

defmodule TestRegistrar do
  use SIP.Session.Registrar
  require Logger
  @behaviour SIP.Session.Registrar

  defp build_aor(reg) do
    # A REGISTER may carry several contacts; this dummy registrar only
    # grants the first binding.
    aor = SIP.Uri.first_contact(reg.contact)

    expires =
      case SIP.Uri.get_uri_param(aor, "expires") do
        {:ok, value} ->
          value = String.to_integer(value)
          value = if value > 300 or value < 60, do: 300, else: value
          Integer.to_string(value)

        _ ->
          "300"
      end

    SIP.Uri.set_header_param(aor, "expires", expires)
  end

  defp registrar_process_loop(state) do
    receive do
      {:REGISTER, reg, _trans_pid, dialog_pid} ->
        # If a register message is received, replay 200 OK
        Logger.info("REGISTRAR: replying to REGISTER")
        aor = build_aor(reg)
        SIP.Dialog.reply(dialog_pid, reg, 200, "OK", contact: aor)
        Logger.info("REGISTRAR: processed an inbound REGISTER")
        # then increase the register counter
        registrar_process_loop(%{state | registered: state.registered + 1})

      {:stop, caller_pid} ->
        send(caller_pid, state.registered)
        nil
    end
  end

  @impl true
  def on_new_registration(dialog_id, _register, _transaction_id) do
    Logger.info("on_new_registration called in test")

    case Process.whereis(:test_registrar) do
      nil ->
        state = %{registered: 0, dialogid: dialog_id}
        new_reg_pid = spawn_link(fn -> registrar_process_loop(state) end)
        Logger.info("Created dummy registrar process #{inspect(new_reg_pid)}")
        # Register the process
        Process.register(new_reg_pid, :test_registrar)
        {:accept, new_reg_pid}

      registrar_pid when is_pid(registrar_pid) ->
        {:accept, registrar_pid}
    end
  end

  @impl true
  def on_registration_expired(_dialog_pid, _app_pid) do
    nil
  end
end

defmodule SIP.Test.B2bua.InboundDialogStub do
  @moduledoc """
  Stands in for a B2BUA's inbound-leg dialog: records the replies sent on it and
  forwards them to the test process as `{:replied, code, reason, req, fields}`.

  Shared by the B2BUA suites. A stub rather than a real dialog because both legs
  would otherwise land on the *same* UDP mockup instance — every `unittest` URI
  resolves to one destination — which would tangle the two directions.

  It tracks the one piece of dialog state anyone asks it for: whether the call on
  this leg is established. The teardown asks before hanging the caller up
  (`SIP.Session.B2bua.release_legs/1`), so a stub that always said "no" would
  hide the very BYE these suites are here to see, and one that always said "yes"
  would invent one on a caller that hung up first.
  """
  use GenServer

  def start_link(test_pid), do: GenServer.start_link(__MODULE__, test_pid)

  @impl true
  def init(test_pid), do: {:ok, %{test: test_pid, state: :initial}}

  @impl true
  def handle_call({:replyreq, req, code, reason, fields}, _from, state) do
    send(state.test, {:replied, code, reason, req, fields})
    {:reply, :ok, note_reply(state, req, code)}
  end

  # A dialog also ORIGINATES: a B2BUA relays onto its inbound leg whatever comes
  # in on the outbound one. The transaction pid handed back is this process — the
  # correlation only ever compares it, never calls it.
  def handle_call({:newreq, req}, _from, state) do
    send(state.test, {:sent_on_inbound, req})
    {:reply, {:ok, self()}, note_sent(state, req)}
  end

  def handle_call(:established?, _from, state), do: {:reply, state.state == :established, state}

  # Same two transitions a real dialog makes: a 2xx to the INVITE that created it
  # establishes it, and a BYE — answered here, or sent by us — ends it.
  defp note_reply(state, req, code) do
    case {Map.get(req, :method), code} do
      {:INVITE, code} when code in 200..299 -> %{state | state: :established}
      {:BYE, _} -> %{state | state: :terminated}
      _ -> state
    end
  end

  defp note_sent(state, req) do
    if Map.get(req, :method) == :BYE, do: %{state | state: :terminated}, else: state
  end
end

defmodule SIP.Test.AppEnv do
  @moduledoc """
  Save the process-global `:elixip2` application env a test module is about to
  mutate, and put it back when the module ends.

  `:proxyuri` and `:proxyusesrv` are read by the transport selector on every
  outbound request, and six test modules write them — one deleting them to be
  "self-contained regardless of run order", the others setting them to their own
  proxy. None but one restored anything, so whichever module ran last decided
  what the next one saw: `SIP.Transac` refusing with `:missingproxyconf`, or an
  INVITE that never went out, depending on the order ExUnit happened to pick.

  Call it from `setup_all` and the module's effect stops being visible to the
  ones that follow, which is what "order-independent" actually means here.
  """
  def preserve(keys) when is_list(keys) do
    saved = Enum.map(keys, &{&1, Application.get_env(:elixip2, &1)})

    ExUnit.Callbacks.on_exit(fn ->
      Enum.each(saved, fn
        {k, nil} -> Application.delete_env(:elixip2, k)
        {k, v} -> Application.put_env(:elixip2, k, v)
      end)
    end)
  end

  @doc "The proxy keys every SIP-sending module touches."
  def preserve_proxy, do: preserve([:proxyuri, :proxyusesrv])
end

Code.require_file("support/wait.exs", __DIR__)
Code.require_file("support/listener_case.exs", __DIR__)

# The SIP stack's three registries are created with `Registry.start_link/1`, so each
# belongs to the process that called `start/0` first — which was the `setup_all` of
# whichever test module happened to get there first. When THAT module ended, its
# setup_all process took the registry with it, and whatever was running by then died
# wholesale: `** (ArgumentError) unknown registry: Registry.SIP.Transac`, surfacing
# as `:transactionfailure` on every dialog the victim tried to create. Five of the
# six SIP.Test.B2bua.Scenario tests at once, on about one full-suite pass in eight,
# on a different module each time — which is what made it look like several
# unrelated flaky suites.
#
# The three `start/0` already answer `:already_started` as success, precisely so
# modules can share the layers; what was missing is an owner that outlives them all.
# This is the same shape as the fake JSR309 server in 52b6bf8: a fixture shared by
# the whole run must not be linked to a test process.
#
# `SIP.Session.ConfigRegistry` is deliberately NOT started here — its `start/0`
# answers `{:ok, pid}` / `{:error, {:already_started, _}}` and several modules match
# on `{:ok, _}`, so pre-starting it would break them.
# From the umbrella root, Mix starts all four apps before the first suite runs, so
# the kelixip server is up while this suite runs — and Kelix.Supervisor supervises
# the very singletons this suite owns and stops at will (FSL.Monitor, the SIP
# registries, SIP.Session.ConfigRegistry). Each stop is a restart there; enough of
# them and the supervisor gives up, the :kelixip application exits, and the
# registries it held vanish under whichever test is running: `unknown registry:
# Registry.SIPDialog`. This suite tests the library, which depends on neither app;
# the kelixip suites start their application again (Kelix.Test.AppBoot).
for app <- [:kelix_modules, :kelixip], do: Application.stop(app)

# What the kelixip boot pushed into the :elixip2 env outlives the stop above. One
# of those keys changes what every call dialog sends: `[session_timer]` is ON on a
# kelixip node and OFF in the framework, and this suite tests the framework — a
# test about session timers turns them on itself. So the framework's own value is
# put back.
Application.put_env(
  :elixip2,
  :session_timer,
  Keyword.put(Application.get_env(:elixip2, :session_timer, []), :enabled, false)
)

_sip_stack_owner =
  spawn(fn ->
    :ok = SIP.Transac.start()
    :ok = SIP.Transport.Selector.start()
    :ok = SIP.Dialog.start()

    receive do
      :never -> :ok
    end
  end)

Enum.each([Registry.SIP.Transac, Registry.SIPTransport, Registry.SIPDialog], fn name ->
  Enum.reduce_while(1..500, nil, fn _, _ ->
    if Process.whereis(name), do: {:halt, :ok}, else: Process.sleep(10) && {:cont, nil}
  end) == :ok || raise("#{inspect(name)} did not come up before the suite started")
end)

defmodule SIP.Test.Journal do
  @moduledoc """
  Keep the sequence diagrams of the suite off the working directory.

  A scenario with `debug: true` journals its run, and without a `:sequence_output`
  FSL renders the journal to `<scenario>_<pid>.puml` in the working directory. The
  modules that care route it elsewhere and put the key back when they end — to
  nil, so an instance still lingering then (SbbPage's relay stays 600 ms after its
  outcome) dropped its diagram next to mix.exs, to be committed by the next
  `git add -A`.

  Two nets. `:sequence_output` defaults to `discard/2`, so restoring the key
  restores a sink, not the file. And the modules that delete the key on purpose,
  to read the file elixipp writes, get whatever they leave behind swept after the
  suite — only the files that appeared during it.
  """

  def discard(_events, _meta), do: {:ok, :discarded}

  def setup do
    Application.put_env(:elixip2, :sequence_output, {__MODULE__, :discard})
    before = MapSet.new(diagrams())

    ExUnit.after_suite(fn _result ->
      Enum.each(diagrams() -- MapSet.to_list(before), &File.rm/1)
    end)
  end

  defp diagrams, do: Path.wildcard("*.puml")
end

Code.require_file("support/test_pki.exs", __DIR__)

ExUnit.start(exclude: if(Elixip.Test.PKI.available?(), do: [:skip], else: [:skip, :needs_pki]))

SIP.Test.Journal.setup()

Code.require_file("support/test_log.exs", __DIR__)
SIP.Test.Log.setup()
