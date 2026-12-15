defmodule Kelix.Control.CLI do
  @moduledoc """
  `kelictl` — the thin CLI frontal onto `Kelix.Control` (design §10.2). It runs no
  SIP stack: it resolves the running node + cookie and does
  `:rpc.call(node, Kelix.Control, fun, args)`, then renders the result as text.

  Shipped inside the `kelixip` release and driven by the `bin/kelictl` overlay,
  which forwards `argv` to `main/1`. Business logic lives in `Kelix.Control`, so
  parity with the REST frontal (P8) is automatic — a command is one `Kelix.Control`
  function plus a thin parse/render clause here.

  `run/2` (parse → dispatch → `{exit_code, text}`) is the testable core; `main/1`
  prints the text and halts. Dispatch is local when the target is this node (so
  tests need no distribution) and `:rpc.call` otherwise.

  One verb is not an operator command: `complete <words…> <prefix>` is the hook the
  shell completion calls (`packaging/completion/kelictl`), and answers a word list on
  stdout. It is absent from `usage/0` for that reason.

  ## Exit codes

  | Code | Means |
  |---|---|
  | `0` | ok |
  | `1` | the command failed, unclassified |
  | `2` | usage, or an argument the command refused (a declared `400`) |
  | `3` | no such object (a declared `404`) |
  | `4` | conflict: it already exists, or is not empty (a declared `409`) |
  | `5` | unavailable: the node, the module or its backend did not answer (a declared `5xx`) |

  `3`/`4`/`5` come from the failing command's **own declaration** (`errors:` in its
  `describe_control/0` entry, read through `Kelix.Control.Route.error_status/2`), so
  the class an operator scripts against is the same one the REST frontal answers with
  — FW-5, `docs/design/DESIGN-MCU.md`.
  """

  @default_node "kelixip@127.0.0.1"

  # The detailed topics of `kelictl help <topic>` (each also reachable as
  # `kelictl <topic> help` for the four that are core nouns).
  @help_topics ["registration", "domain", "mediaserver", "module", "debug", "reload", "drain"]

  @exit_not_found 3
  @exit_conflict 4
  @exit_unavailable 5

  @doc "Release entry point: run `argv`, print the output, halt with the exit code."
  @spec main([String.t()]) :: no_return
  def main(argv) do
    {code, output} = run(argv)
    IO.puts(output)
    System.halt(code)
  end

  @doc """
  Entry point for the `bin/kelictl` overlay, which runs `kelixip rpc` so this
  executes **inside** the live node: run `argv` against the local node and print the
  text. (`rpc` redirects IO back to the operator's terminal.)

  The overlay passes a **list**, one element per shell argument. The `String` clause
  is the older form, kept because a partial deploy can pair a new release with an old
  overlay: it re-splits with `OptionParser.split/1` and therefore cannot recover the
  shell's quoting — `layout='2x2 vga'` arrives as two arguments and
  `muted='{"audio":true}'` loses its inner quotes. That is what the list form fixes,
  and why the two clauses are not equivalent.
  """
  #
  # A non-zero code leaves as `exit({:shutdown, code})`: the `rpc` and `eval`
  # commands of the release re-raise it in the operator's VM, which then halts with
  # that status, prints nothing more, and leaves the node running.
  @spec rpc_main([String.t()] | String.t()) :: :ok
  def rpc_main(argv) when is_list(argv) do
    {code, output} = run(argv, node())
    IO.puts(output)
    if code != 0, do: exit({:shutdown, code})
    :ok
  end

  def rpc_main(arg_string) when is_binary(arg_string),
    do: rpc_main(OptionParser.split(arg_string))

  @doc """
  The systemd `ExecReload` entry point — `systemctl reload kelixip` is exactly
  `kelictl reload-all`, run inside the node.

  It prints the same report (the IO of an `rpc` call comes back to the caller, so the
  report lands in the journal) and **raises** when the reload was rejected: a raise is
  how the release's `rpc` command exits non-zero, and without it systemd would report a
  successful reload of a config the node refused — the very failure the load-time
  contract check exists to prevent.

  Only the reload verdict raises. Nothing here stops or restarts the node.
  """
  @spec reload_main() :: :ok
  def reload_main() do
    {code, output} = run(["reload-all"], node())
    IO.puts(output)

    if code != 0 do
      raise "kelixip reload rejected — the running configuration is unchanged (see above)"
    end

    :ok
  end

  @doc "Parse + dispatch `argv` against `node`, returning `{exit_code, text}`."
  @spec run([String.t()], node) :: {non_neg_integer, String.t()}
  def run(argv, target \\ resolve_node()) do
    case parse(argv) do
      # Help is answered here, with no node call — which is what lets the
      # `bin/kelictl` overlay route these forms through `kelixip eval` instead of
      # `rpc` and answer on a host whose service is DOWN, exactly when an operator
      # reaches for it. Adding a help form here means adding it there too.
      {:help, text} ->
        {0, text}

      # A module command's rendering may be declared by the module itself (the
      # `render:` hint, §8.3.6); resolving it needs the target node, so this one
      # cannot go through the pure render/2. The words after the module name are
      # split into command name + arguments here, against the declared names.
      {:ok, {:module, module, words}, fun, _args} when is_list(words) ->
        {cmd, rest} = resolve_module_command(target, module, words)
        render_module(module, cmd, call(target, fun, [module, cmd, module_args(rest)]), target)

      # `monitor continuous` does not fit the one-shot render/2 pipeline: it stays
      # open, printing a frame per push, and only returns once stdin closes.
      {:ok, :monitor_continuous, _fun, []} ->
        monitor_continuous(target)

      {:ok, tag, fun, args} ->
        render(tag, call(target, fun, args))

      # Completion cannot fail: the shell reads stdout as a word list, so an
      # unreachable node, a registry that is not running (the `eval` fallback of
      # bin/kelictl) and an unknown context all answer the same way — the words we
      # know for sure, exit 0. Hence its own branch rather than a render/2 clause,
      # which the generic {:error, _} ones above it would have swallowed.
      {:complete, source, prefix, static} ->
        {0, completion_output(source, prefix, static, target)}

      {:error, msg} ->
        {2, msg}
    end
  end

  # ── parsing (argv → {tag, Kelix.Control fun, args}) ──────────────────────────

  # ── help ─────────────────────────────────────────────────────────────────────
  #
  # The core commands document themselves here rather than only in
  # docs/kelixip/, because the operator asking "what does `registration remove`
  # take" is on the box, in a shell, and the answer that reaches them is the one the
  # binary carries. Each topic names its REST route too — the same
  # `[GET /path]` convention a module's declared help already prints, so the two
  # frontals are read side by side (parity is the design, §10.2).
  defp parse([]), do: {:help, usage()}
  defp parse(["help"]), do: {:help, usage()}
  defp parse([flag]) when flag in ["-h", "--help"], do: {:help, usage()}

  defp parse(["help", topic]) do
    case help_topic(topic) do
      nil -> {:error, unknown_topic(topic)}
      text -> {:help, text}
    end
  end

  # `<noun> help` reads better than `help <noun>` to whoever just typed the noun,
  # and it is the form a module namespace already uses (`kelictl mcu help`). Both
  # spellings answer the same text. These clauses must precede the `[noun | _]`
  # usage fallbacks below, which would otherwise swallow them.
  defp parse([topic, "help"])
       when topic in ["registration", "domain", "mediaserver", "module", "debug"],
       do: {:help, help_topic(topic)}

  defp parse(["status"]), do: {:ok, :status, :status, []}
  defp parse(["monitor"]), do: {:ok, :monitor, :monitor, []}
  defp parse(["monitor", "continuous"]), do: {:ok, :monitor_continuous, :subscribe_monitor, []}
  defp parse(["registration", "list"]), do: {:ok, :regs, :registrations, []}
  defp parse(["registration", "list", domain]), do: {:ok, :reg_domain, :registrations, [domain]}

  defp parse(["registration", "show", domain, aor]),
    do: {:ok, :registration, :registration, [domain, aor]}

  defp parse(["registration", "remove", domain, aor]),
    do: {:ok, :ok, :unregister, [domain, aor, :all]}

  defp parse(["registration", "remove", domain, aor, contact]),
    do: {:ok, :ok, :unregister, [domain, aor, contact]}

  defp parse(["registration" | _]), do: {:error, usage_registration()}

  defp parse(["domain", "list"]), do: {:ok, :domains, :domains, []}
  defp parse(["domain", "show", name]), do: {:ok, :domain, :domain, [name]}
  defp parse(["domain", "reload-all"]), do: {:ok, :ok, :reload_domains, []}

  defp parse(["domain", "delete" | rest]) do
    case write_flags(rest) do
      {:ok, opts, [name]} -> {:ok, :domain_delete, :delete_domain, [name, opts]}
      {:ok, _opts, _args} -> {:error, usage_domain()}
      err -> err
    end
  end

  # The edits of one domain (`docs/design/dynamic-domains-plan.md`, §4): positional
  # words name what is edited, `name=value` tokens are its arguments, and
  # `--version` / `--admin` may come anywhere.
  defp parse(["domain", "create", name | rest]),
    do: domain_edit(rest, :created, :create_domain, &[name, &1, &2])

  defp parse(["domain", d, "set" | rest]),
    do: domain_edit(rest, :ok, :set_domain, &[d, &1, &2])

  defp parse(["domain", d, "alias", op, host | rest]) when op in ["add", "remove"],
    do: domain_edit(rest, :ok, :"#{op}_alias", fn _attrs, opts -> [d, host, opts] end, [])

  defp parse(["domain", d, "registrar", "set" | rest]),
    do: domain_edit(rest, :ok, :set_registrar, &[d, &1, &2])

  defp parse(["domain", d, "registrar", "remove" | rest]),
    do: domain_edit(rest, :ok, :remove_registrar, fn _attrs, opts -> [d, opts] end, [])

  defp parse(["domain", d, "presence", op, package | rest]) when op in ["add", "set"],
    do: domain_edit(rest, :ok, :"#{op}_presence", &[d, package, &1, &2])

  defp parse(["domain", d, "presence", "remove", package | rest]),
    do: domain_edit(rest, :ok, :remove_presence, fn _attrs, opts -> [d, package, opts] end, [])

  defp parse(["domain", d, "presence", package, "subscribe" | rest]),
    do: rule_edit(d, {:subscribe, package}, rest)

  defp parse(["domain", d, "options", "keepalive", "set" | rest]) do
    with {:ok, opts, tokens} <- write_flags(rest),
         {:ok, %{"script" => script} = attrs} when map_size(attrs) == 1 <- name_values(tokens) do
      {:ok, {:domain_edit, :ok}, :set_keepalive, [d, script, opts]}
    else
      {:error, _} = err -> err
      _ -> {:error, usage_domain()}
    end
  end

  defp parse(["domain", d, "options", "keepalive", "remove" | rest]),
    do: domain_edit(rest, :ok, :remove_keepalive, fn _attrs, opts -> [d, opts] end, [])

  defp parse(["domain", d, list | rest]) when list in ["call", "chat", "options"],
    do: rule_edit(d, String.to_existing_atom(list), rest)

  # `domain` is a core noun, so it never reaches the module dispatch below: a
  # mistyped sub-command gets the domain usage rather than "unknown module".
  defp parse(["domain" | _]), do: {:error, usage_domain()}

  defp parse(["mediaserver", "list"]), do: {:ok, :mediaservers, :mediaservers, []}
  defp parse(["mediaserver", "show", name]), do: {:ok, :mediaserver, :mediaserver, [name]}

  defp parse(["mediaserver", onoff, name]) when onoff in ["enable", "disable"],
    do: {:ok, :mediaserver_toggle, :mediaserver_toggle, [name, onoff == "enable"]}

  # `mediaserver` is a core noun too — and the pool entry it names is not the `mcu`
  # module, which owns its own command namespace (`kelictl mcu conference.list`).
  defp parse(["mediaserver" | _]), do: {:error, usage_mediaserver()}

  defp parse(["module", "list"]), do: {:ok, :module_list, :module_commands, []}

  defp parse(["module", "reload", name]),
    do: {:ok, {:module_reload, name}, :module_reload, [name]}

  # `module` is a core noun, like `domain` above: a mistyped sub-command gets this
  # usage instead of being taken for a module named "module".
  defp parse(["module" | _]), do: {:error, usage_module()}

  defp parse(["log-level", lvl]), do: {:ok, :ok, :set_log_level, [lvl]}
  defp parse(["graceful-shutdown"]), do: {:ok, :ok, :graceful_shutdown, []}
  defp parse(["drain"]), do: {:ok, :ok, :drain, []}
  defp parse(["undrain"]), do: {:ok, :ok, :undrain, []}

  defp parse(["stop", id]) do
    case Integer.parse(id) do
      {n, ""} -> {:ok, {:stop, n}, :shutdown_scenario, [n]}
      _ -> {:error, "stop: <id> must be an integer"}
    end
  end

  # `run <script> <domain> [name=value…]`: the tokens become the script's
  # `run_args`, string to string — REST takes typed JSON, a command line has only
  # strings to give.
  defp parse(["run", script, domain | tokens]) do
    case Enum.find(tokens, &(not String.contains?(&1, "="))) do
      nil ->
        args = Map.new(tokens, &(&1 |> String.split("=", parts: 2) |> List.to_tuple()))
        {:ok, :run, :run_script, [script, domain, args]}

      bad ->
        {:error, "run: #{inspect(bad)} is not name=value"}
    end
  end

  defp parse(["run" | _]), do: {:error, "usage: kelictl run <script> <domain> [name=value…]"}

  defp parse(["debug", "list"]), do: {:ok, :traces, :traces, []}

  # `--format-puml` and `--full` anywhere after `show`, like `--notify` for
  # reload-script: the rendering is kelictl's, the node answers the journal.
  defp parse(["debug", "show" | rest]) do
    {puml?, rest} = pop_flag(rest, "--format-puml")
    {full?, rest} = pop_flag(rest, "--full")
    format = if puml?, do: :plantuml, else: :ladder

    case rest do
      [id] ->
        case Integer.parse(id) do
          {n, ""} -> {:ok, {:trace, format, full?}, :trace, [n]}
          _ -> {:error, "debug show: <id> must be an integer"}
        end

      _ ->
        {:error, usage_debug()}
    end
  end

  # Debug triggers (debug-triggers-plan.md): before `debug <id> on|off`, whose
  # first argument is any word.
  defp parse(["debug", "trigger", "list"]), do: {:ok, :triggers, :debug_triggers, [nil]}

  defp parse(["debug", "trigger", "list", domain]),
    do: {:ok, :triggers, :debug_triggers, [domain]}

  defp parse(["debug", "trigger", "show", domain, script]),
    do: {:ok, :trigger, :debug_trigger, [domain, script]}

  # `count=N for=<duration> [caller=U | callee=U | source=IP[/len]]`, `--admin`
  # anywhere. `for` reads better on a command line; the node calls it `duration`.
  defp parse(["debug", "trigger", "set", domain, script | rest]) do
    with {:ok, actor, tokens} <- trigger_flags(rest),
         {:ok, attrs} <- trigger_attrs(tokens) do
      {:ok, :trigger_set, :set_debug_trigger, [domain, script, attrs, [actor: actor]]}
    end
  end

  defp parse(["debug", "trigger", "remove", domain, script | rest]) do
    case trigger_flags(rest) do
      {:ok, actor, []} ->
        {:ok, :trigger_removed, :remove_debug_trigger, [domain, script, [actor: actor]]}

      {:ok, _actor, _extra} ->
        {:error, usage_trigger()}

      err ->
        err
    end
  end

  defp parse(["debug", "trigger" | _]), do: {:error, usage_trigger()}

  defp parse(["debug", id, onoff]) when onoff in ["on", "off"] do
    case Integer.parse(id) do
      {n, ""} -> {:ok, {:debug, n, onoff}, :debug_scenario, [n, String.to_atom(onoff)]}
      _ -> {:error, "debug: <id> must be an integer"}
    end
  end

  # `debug` is a core noun: a mistyped sub-command gets its usage, not the module
  # dispatch below.
  defp parse(["debug" | _]), do: {:error, usage_debug()}

  defp parse(["reload-all"]), do: {:ok, :reload_all, :reload_all, []}

  defp parse(["reload-script" | rest]) do
    {notify?, names} = pop_flag(rest, "--notify")

    if names == [],
      do: {:error, "reload-script: needs at least one script name"},
      else: {:ok, :map, :reload_script, [names, notify?]}
  end

  # The shell completion hook (`packaging/completion/kelictl`). It passes the words
  # already typed and, always last, the prefix being completed — empty when the
  # cursor follows a space, which is what tells "complete the third word" from
  # "complete the second one". Candidates come back one per line; see the section
  # below for what answers each context.
  #
  # This clause precedes the module dispatch, so `complete` is a reserved first word
  # — a module of that name keeps its commands over REST.
  defp parse(["complete" | words]) do
    case Enum.split(words, -1) do
      {context, [prefix]} -> complete(context, prefix)
      {[], []} -> complete([], "")
    end
  end

  # `<module> help` is answered by the CLI from Kelix.Control.Registry (FW-5,
  # `docs/design/DESIGN-MCU.md`): a module declares its command set once and
  # gets its usage for free — nothing to write, nothing to keep in sync. `help` is
  # therefore reserved on a module namespace; a module that declares a command of
  # that name keeps it reachable over REST.
  defp parse([module, "help"]), do: {:ok, {:module_help, module, nil}, :module_commands, [module]}

  # `<module> help <cmd>` narrows it to one command, with its arguments' own help —
  # a module's full surface plus every vocabulary would be a screenful to scroll.
  # The command may be several words (`queue help member add`), so every word after
  # `help` is joined into its name.
  defp parse([module, "help" | rest]),
    do: {:ok, {:module_help, module, Enum.join(rest, " ")}, :module_commands, [module]}

  # module-contributed command: <module> <cmd…> [name=value…]. A command may be
  # declared as several words (`queue member add`), so the whole word list is kept
  # here and run/2 resolves where the command name ends against the names the node
  # declared; what follows is the arguments.
  defp parse([module | words]) when words != [],
    do: {:ok, {:module, module, words}, :module_command, []}

  defp parse(_), do: {:error, usage()}

  # `args.(attrs, opts)` builds the Kelix.Control arguments. `allowed` limits the
  # name=value tokens; `nil` takes any, and Kelix.Control says which it refuses.
  defp domain_edit(rest, kind, fun, args, allowed \\ nil) do
    with {:ok, opts, tokens} <- write_flags(rest),
         {:ok, attrs} <- name_values(tokens),
         :ok <- if(allowed && attrs != %{}, do: {:error, usage_domain()}, else: :ok) do
      {:ok, {:domain_edit, kind}, fun, args.(attrs, opts)}
    end
  end

  defp rule_edit(d, list, ["add", rule | rest]),
    do: domain_edit(rest, :added, :add_rule, &[d, list, rule, &1, &2])

  defp rule_edit(d, list, ["update", n | rest]),
    do: domain_edit(rest, :ok, :update_rule, &[d, list, n, &1, &2])

  defp rule_edit(d, list, ["move", n | rest]) do
    with {:ok, opts, tokens} <- write_flags(rest),
         {:ok, %{"to" => to} = attrs} when map_size(attrs) == 1 <- name_values(tokens) do
      {:ok, {:domain_edit, :ok}, :move_rule, [d, list, n, to, opts]}
    else
      {:error, _} = err -> err
      _ -> {:error, usage_domain()}
    end
  end

  defp rule_edit(d, list, ["remove", n | rest]),
    do: domain_edit(rest, :ok, :remove_rule, fn _attrs, opts -> [d, list, n, opts] end, [])

  defp rule_edit(_d, _list, _rest), do: {:error, usage_domain()}

  defp name_values(tokens) do
    case Enum.find(tokens, &(not String.contains?(&1, "="))) do
      nil -> {:ok, Map.new(tokens, &(&1 |> String.split("=", parts: 2) |> List.to_tuple()))}
      bad -> {:error, "domain: #{inspect(bad)} is not name=value"}
    end
  end

  defp pop_flag(args, flag), do: {flag in args, Enum.reject(args, &(&1 == flag))}

  defp trigger_flags(args) do
    case OptionParser.parse(args, strict: [admin: :string]) do
      {opts, rest, []} -> {:ok, opts[:admin], rest}
      {_opts, _rest, [{flag, _} | _]} -> {:error, "debug trigger: bad option #{flag}"}
    end
  end

  defp trigger_attrs(tokens) do
    case Enum.find(tokens, &(not String.contains?(&1, "="))) do
      nil ->
        attrs =
          Map.new(tokens, fn token ->
            case String.split(token, "=", parts: 2) do
              ["for", value] -> {"duration", value}
              [name, value] -> {name, value}
            end
          end)

        {:ok, attrs}

      bad ->
        {:error, "debug trigger: #{inspect(bad)} is not name=value\n" <> usage_trigger()}
    end
  end

  # `--version N` (the snapshot the command was read against) and `--admin NAME`
  # (who asked, for the node's log), anywhere among the arguments.
  defp write_flags(args) do
    case OptionParser.parse(args, strict: [version: :integer, admin: :string]) do
      {opts, rest, []} ->
        {:ok,
         Enum.map(opts, fn
           {:admin, a} -> {:actor, a}
           other -> other
         end), rest}

      {_opts, _rest, [{flag, _} | _]} ->
        {:error, "domain: bad option #{flag} — --version takes an integer, --admin a name"}
    end
  end

  # The `name=value` tokens an operator types become the named arguments a module
  # declares (`describe_control/0` `args:`, which is also what `<module> help`
  # prints), so `handle_control/2` reads one shape whichever frontal it came from —
  # REST already hands it the path, query and body keys merged at the top level.
  #
  # The frontal is where this belongs: it is the one that knows the CLI form.
  # Leaving it to each module meant three readings of one convention, and
  # `kelictl presence list domain=…` reached a module that had none — it answered
  # "domain is required" to a command line that named one.
  #
  # The raw list stays under "args": a command that takes none answers on what it
  # was not asked for (`Kelix.Mod.AuthDb`), and one that types its values does it
  # from the tokens (`Kelix.Mod.Mcu.Args`).
  defp module_args(tokens) do
    named =
      for token <- tokens, into: %{} do
        case String.split(token, "=", parts: 2) do
          [name, value] -> {name, value}
          [flag] -> {flag, true}
        end
      end

    Map.put(named, "args", tokens)
  end

  # The split between command name and arguments when the command is several words
  # (`queue member add acd.example.com support alice@example.com`): the longest
  # prefix of `words` whose space-joined form is a name the module declared wins,
  # and the remaining words are the arguments. When the node cannot say — its
  # registry is down, the `eval` fallback — or nothing matches, the first word is
  # the command, exactly as before multi-word commands existed.
  defp resolve_module_command(target, module, words) do
    case call(target, :module_commands, [module]) do
      {:ok, %{commands: commands}} ->
        case command_prefix(words, MapSet.new(commands, & &1.name)) do
          {n, cmd} -> {cmd, Enum.drop(words, n)}
          nil -> {hd(words), tl(words)}
        end

      _ ->
        {hd(words), tl(words)}
    end
  end

  # `{word_count, name}` of the longest declared command name that is a prefix of
  # `words`, or `nil` when none is.
  defp command_prefix(words, names) do
    longest = names |> Enum.map(&length(String.split(&1, " "))) |> Enum.max(fn -> 1 end)
    limit = min(longest, length(words))

    case Enum.find(limit..1//-1, fn n ->
           MapSet.member?(names, Enum.join(Enum.take(words, n), " "))
         end) do
      nil -> nil
      n -> {n, Enum.join(Enum.take(words, n), " ")}
    end
  end

  # ── completion candidates ────────────────────────────────────────────────────
  #
  # One clause per context, each returning `{:complete, source, prefix, static}`:
  # `static` is what this file knows on its own, `source` is the
  # `{Kelix.Control fun, args, what to read out of the result}` that only the live
  # node can answer, or `nil`. The word list an operator gets is therefore the tree
  # `parse/1` dispatches PLUS what the node holds — the commands each loaded module
  # declares, the served domains, the pool entries, the AORs. A shipped shell script
  # could know none of that, and a second copy of the static half would be free to
  # drift from this one.
  #
  # No clause here reaches the node: `completion_output/4` does, and tolerates its
  # absence. A vocabulary `Kelix.Control` validates against is a pure function and is
  # read locally, so it stays the same one list.

  @completion_commands [
    "status",
    "monitor",
    "registration",
    "domain",
    "mediaserver",
    "module",
    "log-level",
    "stop",
    "run",
    "debug",
    "reload-all",
    "reload-script",
    "drain",
    "undrain",
    "graceful-shutdown",
    "help"
  ]

  # The sub-commands of each core noun — the nouns that never reach the module
  # dispatch. `help` is one of them: it is the form that answers with the service
  # down, which is when an operator reaches for it.
  @completion_verbs %{
    "registration" => ["list", "show", "remove", "help"],
    "domain" => ["list", "show", "reload-all", "create", "delete", "help"],
    "mediaserver" => ["list", "show", "enable", "disable", "help"],
    "module" => ["list", "reload", "help"],
    "debug" => ["list", "show", "trigger", "help"]
  }

  defp complete([], prefix),
    do: {:complete, {:module_commands, [], :module_names}, prefix, @completion_commands}

  defp complete(["help"], prefix), do: {:complete, nil, prefix, @help_topics}

  defp complete(["log-level"], prefix),
    do: {:complete, nil, prefix, Kelix.Control.log_levels()}

  defp complete(["stop"], prefix), do: {:complete, {:monitor, [], :instance_ids}, prefix, []}

  # `debug <id> on|off` takes a running instance, `debug show <id>` a kept trace:
  # the ids come from two different places.
  defp complete(["debug"], prefix),
    do: {:complete, {:monitor, [], :instance_ids}, prefix, @completion_verbs["debug"]}

  defp complete(["debug", "trigger"], prefix),
    do: {:complete, nil, prefix, ~w(list show set remove)}

  defp complete(["debug", "trigger", verb], prefix) when verb in ~w(list show set remove),
    do: {:complete, {:domains, [], :named_rows}, prefix, []}

  # `show` and `remove` take a script that has a rule, `set` any script the
  # domain serves.
  defp complete(["debug", "trigger", verb, domain], prefix) when verb in ~w(show remove),
    do: {:complete, {:debug_triggers, [domain], :trigger_scripts}, prefix, []}

  defp complete(["debug", "trigger", "set", domain], prefix),
    do: {:complete, {:domain_scripts, [domain], :ok_strings}, prefix, []}

  defp complete(["debug", "trigger", "set", _domain, _script | _typed], prefix),
    do: {:complete, nil, prefix, ~w(count= for= caller= callee= source= --admin)}

  defp complete(["debug", "trigger", "remove", _domain, _script | _typed], prefix),
    do: {:complete, nil, prefix, ["--admin"]}

  defp complete(["debug", "show" | _typed], prefix),
    do: {:complete, {:traces, [], :instance_ids}, prefix, ["--format-puml", "--full"]}

  defp complete(["debug", id], prefix) when id not in ["list", "show", "trigger", "help"],
    do: {:complete, nil, prefix, ["on", "off"]}

  defp complete(["monitor"], prefix), do: {:complete, nil, prefix, ["continuous"]}

  # Every word after `reload-script` is another script name, and `--notify` is
  # accepted anywhere among them (`pop_flag/2` does not care where), so the context
  # length says nothing here.
  defp complete(["reload-script" | _typed], prefix),
    do: {:complete, {:script_names, [], :strings}, prefix, ["--notify"]}

  defp complete(["registration", verb], prefix) when verb in ["list", "show", "remove"],
    do: {:complete, {:domains, [], :named_rows}, prefix, []}

  # An AOR is unique only within its domain, so the domain already typed is what is
  # asked — not the whole location service.
  defp complete(["registration", verb, domain], prefix) when verb in ["show", "remove"],
    do: {:complete, {:registrations, [domain], :aors}, prefix, []}

  defp complete(["domain", verb], prefix) when verb in ["show", "delete"],
    do: {:complete, {:domains, [], :named_rows}, prefix, []}

  # `domain` is followed by a verb, or by the name of the domain to edit.
  defp complete(["domain"], prefix),
    do: {:complete, {:domains, [], :named_rows}, prefix, @completion_verbs["domain"]}

  defp complete(["domain", d], prefix) when d not in ["list", "reload-all", "create", "help"],
    do: {:complete, nil, prefix, ~w(set alias registrar presence call chat options)}

  defp complete(["domain", _d, element], prefix) do
    words =
      case element do
        "alias" -> ~w(add remove)
        "registrar" -> ~w(set remove)
        "presence" -> ~w(add set remove)
        "options" -> ~w(add update move remove keepalive)
        list when list in ["call", "chat"] -> ~w(add update move remove)
        _ -> []
      end

    {:complete, nil, prefix, words}
  end

  defp complete(["mediaserver", verb], prefix) when verb in ["show", "enable", "disable"],
    do: {:complete, {:mediaservers, [], :named_rows}, prefix, []}

  defp complete(["module", "reload"], prefix),
    do: {:complete, {:module_commands, [], :module_names}, prefix, []}

  defp complete([noun], prefix) when is_map_key(@completion_verbs, noun),
    do: {:complete, nil, prefix, @completion_verbs[noun]}

  # A core noun whose argument is already complete, or mistyped: no word to offer,
  # and above all not the module dispatch below — `domain` is not a module.
  defp complete([noun | _rest], prefix) when is_map_key(@completion_verbs, noun),
    do: {:complete, nil, prefix, []}

  # A command name may be several words (`queue member add`), so the first word of
  # each declared name is what completes right after the module — `member`, not
  # `member add`.
  defp complete([module], prefix),
    do: {:complete, {:module_commands, [module], :command_first_words}, prefix, ["help"]}

  defp complete([module, "help"], prefix),
    do: {:complete, {:module_commands, [module], :command_first_words}, prefix, []}

  # A module command takes `name=value` arguments, so once the command name is
  # fully typed the names it declares are the candidates, minus the ones already
  # given — and so are the VALUES an argument declares a vocabulary for
  # (`values:` in its declaration, resolved on the node: `queue show ⇥` →
  # `support@acd.example.com`, one bare token binding both the slug and its
  # domain). The typed words are resolved exactly as run/2 resolves them: when
  # they are a strict prefix of a declared multi-word name, the next word of that
  # name is offered instead (`queue member ⇥` → add, rm). A prefix that holds an
  # `=` is the value of a `name=`: its vocabulary is the module's business and is
  # not guessed here — the bare token is the form that carries one.
  defp complete([module | words], prefix) do
    if String.contains?(prefix, "=") do
      {:complete, nil, prefix, []}
    else
      {:complete, {:module_commands, [module], {:command_context, words}}, prefix, []}
    end
  end

  defp completion_output(source, prefix, static, target) do
    (static ++ dynamic_candidates(source, target))
    |> Enum.filter(&String.starts_with?(&1, prefix))
    |> Enum.uniq()
    |> Enum.sort()
    |> Enum.join("\n")
  end

  defp dynamic_candidates(nil, _target), do: []

  # The module-command context asks the node more than once: the declared
  # commands, then — once the typed words resolve to one of them — the binding
  # those words produce and the value vocabulary each still-free argument
  # declares. All three are the node's business, the CLI only filters by prefix.
  defp dynamic_candidates({:module_commands, [module], {:command_context, words}}, target) do
    case call(target, :module_commands, [module]) do
      {:ok, %{commands: commands}} -> command_context_candidates(module, words, commands, target)
      _ -> []
    end
  catch
    _, _ -> []
  end

  defp dynamic_candidates({fun, args, kind}, target) do
    completion_names(kind, call(target, fun, args))
  catch
    # call/3 rescues exceptions; a control layer that is not running EXITS instead
    # (a GenServer call to a dead name), which is exactly the `eval` fallback case.
    _, _ -> []
  end

  defp completion_names(:module_names, modules) when is_map(modules), do: Map.keys(modules)

  defp completion_names(:command_first_words, {:ok, %{commands: commands}}),
    do: commands |> Enum.map(&(&1.name |> String.split(" ") |> hd())) |> Enum.uniq()

  defp completion_names(:named_rows, rows) when is_list(rows), do: Enum.map(rows, & &1.name)
  defp completion_names(:strings, names) when is_list(names), do: names
  defp completion_names(:ok_strings, {:ok, names}) when is_list(names), do: names

  defp completion_names(:trigger_scripts, rules) when is_list(rules),
    do: Enum.map(rules, & &1.script)

  defp completion_names(:instance_ids, rows) when is_list(rows),
    do: for(%{id: id} <- rows, id != nil, do: to_string(id))

  defp completion_names(:aors, {:ok, %{registrations: rows}}), do: Enum.map(rows, & &1.aor)

  # An unreachable node, an unknown domain, an unknown module: no candidate, no
  # error. The shell has no way to show one.
  defp completion_names(_kind, _other), do: []

  # What a module command offers once its name is resolved: the `name=` of each
  # argument still free, plus the values each of those arguments declares
  # (`values:` in its declaration — `queue member rm support@acd ⇥` offers the
  # members of that queue). The words already typed are split exactly as run/2
  # splits them (positional_binding on the node), so an argument bound by a bare
  # token is not offered again as `name=`.
  defp command_context_candidates(module, words, commands, target) do
    names = Enum.map(commands, & &1.name)

    case command_prefix(words, MapSet.new(names)) do
      nil ->
        # the words typed so far are not a command name: offer the next word of the
        # declared names they extend
        prefix = Enum.join(words, " ")

        for name <- names, String.starts_with?(name, prefix <> " ") do
          name |> String.slice(String.length(prefix) + 1..-1//1) |> String.split(" ") |> hd()
        end
        |> Enum.uniq()

      {n, cmd} ->
        case Enum.find(commands, &(&1.name == cmd)) do
          %{args: args} ->
            rest = Enum.drop(words, n)
            {named, tokens} = Enum.split_with(rest, &String.contains?(&1, "="))

            bound =
              Map.new(named, fn token ->
                [name, value] = String.split(token, "=", parts: 2)
                {name, value}
              end)

            {bound, free} =
              case call(target, :positional_binding, [module, cmd, bound, tokens]) do
                {b, f} when is_map(b) and is_list(f) -> {b, f}
                _ -> {bound, Enum.map(args, & &1.name)}
              end

            arg_names = for a <- args, a.name in free, do: a.name <> "="

            values =
              case call(target, :module_arg_values, [module, cmd, free, bound]) do
                vocabs when is_map(vocabs) -> vocabs |> Map.values() |> Enum.concat()
                _ -> []
              end

            arg_names ++ values

          _ ->
            []
        end
    end
  end

  # ── dispatch (local when targeting this node, else RPC) ──────────────────────

  defp call(target, fun, args) do
    cond do
      target == node() -> apply(Kelix.Control, fun, args)
      true -> rpc(target, fun, args)
    end
  rescue
    e -> {:error, {:exception, Exception.message(e)}}
  end

  defp rpc(target, fun, args) do
    case :rpc.call(target, Kelix.Control, fun, args) do
      {:badrpc, reason} -> {:error, {:unreachable, reason}}
      other -> other
    end
  end

  # ── rendering ({tag, result} → {exit_code, text}) ────────────────────────────

  defp render({:module_help, name, _cmd}, {:error, :unknown_module}),
    do: {1, "error: no module named \"#{name}\" is loaded (kelictl module list)"}

  defp render({:debug, id, _onoff}, {:error, :not_found}),
    do: {@exit_not_found, "no scenario #{id} in progress (kelictl monitor)"}

  defp render({:trace, _format, _full?}, {:error, :not_found}),
    do: {@exit_not_found, "no journal kept for this id (kelictl debug list)"}

  defp render({:debug, id, "on"}, {:error, :journal_written}),
    do:
      {@exit_conflict,
       "the journal of scenario #{id} was already written, and a scenario has only one — " <>
         "`kelictl debug show #{id}`"}

  defp render(tag, {:error, reason}) when tag in [:trigger, :trigger_set, :trigger_removed] do
    {class, message} = Kelix.Control.debug_trigger_error(reason)
    code = %{not_found: @exit_not_found, invalid: 2, unavailable: @exit_unavailable}[class]
    {code, "error: " <> message}
  end

  defp render(:run, {:error, :not_found}), do: {@exit_not_found, "no such domain"}

  defp render(:run, {:error, :bad_script_name}),
    do: {1, "run: a script name from script_dir, not a path"}

  defp render(:run, {:error, {:script, reason}}),
    do:
      {1,
       "run: the script does not load: #{if is_binary(reason), do: reason, else: inspect(reason)}"}

  defp render(:run, {:error, {:rejected, code, reason}}),
    do: {@exit_unavailable, "run: refused, #{code} #{reason}"}

  defp render(:domain, {:error, :not_found}), do: {@exit_not_found, "no such domain"}

  defp render(:domain_delete, {:error, :not_found}), do: {@exit_not_found, "no such domain"}

  defp render(tag, {:error, reason})
       when tag == :domain_delete or (is_tuple(tag) and elem(tag, 0) == :domain_edit),
       do: domain_write_error(reason)

  defp render(:reg_domain, {:error, :not_found}), do: {@exit_not_found, "no such domain"}
  defp render(:registration, {:error, :not_found}), do: {@exit_not_found, "no such registration"}
  defp render(:mediaserver, {:error, :not_found}), do: {@exit_not_found, "no such media server"}

  defp render({:stop, id}, {:error, :not_found}),
    do: {@exit_not_found, "no scenario #{id} in progress (kelictl monitor)"}

  defp render(:mediaserver_toggle, {:error, :unknown}),
    do: {@exit_not_found, "no such media server"}

  defp render({:module_reload, name}, {:error, :not_configured}),
    do: {@exit_not_found, "no [module.#{name}] block is configured"}

  # A command that already phrased its own failure (the TOML/script reasons of
  # `reload_domains`, multi-line and meant to be read) is printed as written:
  # `inspect/1` would escape it into one quoted line.
  defp render(_tag, {:error, reason}) when is_binary(reason), do: {1, "error: #{reason}"}

  defp render(_tag, {:error, reason}), do: {1, "error: #{inspect(reason)}"}

  defp render(:status, %{} = s) do
    lines =
      [
        "node:            #{s.node}",
        "version:         #{Map.get(s, :version, "unknown")}",
        "uptime:          #{format_uptime(s.uptime_ms)}",
        "active calls:    #{Map.get(s.instances, :active, 0)}",
        "listeners:       #{format_listeners(Map.get(s, :listeners, []))}",
        "domains version: #{s.domains_version}",
        "domains file:    #{format_domains_file(s)}",
        "modules:         #{Enum.join(s.modules, ", ")}",
        "media pool:      #{format_pool(s.media_pool)}"
      ] ++ module_status_lines(Map.get(s, :module_status, %{}))

    {0, Enum.join(lines, "\n")}
  end

  defp render(:monitor, []), do: {0, "no scenario in progress"}

  defp render(:monitor, rows) when is_list(rows) do
    {0,
     table(
       [
         "id",
         "domain",
         "function",
         "script",
         "account",
         "state",
         "event",
         "command",
         "medias",
         "mediaserver",
         "outbound"
       ],
       rows,
       &[
         # ● : the instance's journal is on (kelictl debug <id> on)
         if(Map.get(&1, :traced), do: "#{&1.id} ●", else: to_string(&1.id)),
         &1.domain,
         # A conversation is one instance for many MESSAGEs: it says how many.
         case Map.get(&1, :messages) do
           nil -> to_string(&1.function)
           n -> "#{&1.function} (#{n} msg)"
         end,
         # WHICH scenario runs here — the file domains.toml routed to, the way
         # elixipp's --monitor names the scenario module. The pool knows it even
         # when the FSM view does not, so it is never empty for a live instance.
         dash(Map.get(&1, :script)),
         dash(&1.account),
         dash(&1.state),
         dash(&1.event),
         dash(&1.command),
         # These three never dash: they carry "n/a" / "none" of their own, which
         # says "does not apply here" where a dash says "no value yet".
         dash(&1.medias),
         dash(&1.mediaserver),
         dash(&1.outbound)
       ]
     )}
  end

  defp render(:regs, []), do: {0, "no domain served"}

  # One section per served domain, in domains.toml order: registrations are keyed
  # per domain in the store, and a domain with none is still worth a line — "served,
  # empty" and "not served" are what the operator is trying to tell apart.
  defp render(:regs, entries) when is_list(entries),
    do: {0, Enum.map_join(entries, "\n\n", &domain_registrations_block/1)}

  defp render(:reg_domain, {:ok, entry}), do: {0, domain_registrations_block(entry)}

  # One numbered paragraph per binding. Absent fields are omitted rather than
  # dashed: `instance` / `reg-id` / `methods` are what a given handset chose to
  # send, and a column of dashes says nothing.
  defp render(:registration, {:ok, row}), do: {0, registration_block(row)}

  defp render(:domains, []), do: {0, "no domain served"}

  defp render(:domains, rows) when is_list(rows) do
    {0,
     table(
       ["domain", "aliases", "functions", "calls", "regs", "max"],
       rows,
       &[
         &1.name,
         dash(Enum.join(&1.aliases, ", ")),
         dash(Enum.join(&1.functions, ", ")),
         to_string(&1.active_calls),
         to_string(&1.registrations),
         if(&1.max_calls, do: to_string(&1.max_calls), else: "-")
       ]
     )}
  end

  defp render(:domain, {:ok, d}) do
    # a node older than the chat function sends no `chat` key
    lines =
      [
        "domain:        #{d.name}",
        "aliases:       #{dash(Enum.join(d.aliases, ", "))}",
        "max calls:     #{if d.max_calls, do: d.max_calls, else: "unlimited"}",
        "active calls:  #{d.active_calls}",
        "registrations: #{d.registrations}",
        "version:       #{Map.get(d, :version, "unknown")}",
        "registrar:     #{format_function(d.registrar)}",
        if(d.presence == [], do: "presence:      (disabled)", else: "presence:")
      ] ++
        format_presence(d.presence) ++
        [if(d.dial_plan == [], do: "dial-plan:     (disabled)", else: "dial-plan:")] ++
        format_dial_plan(d.dial_plan) ++
        [if(Map.get(d, :chat, []) == [], do: "chat:          (disabled)", else: "chat:")] ++
        format_dial_plan(Map.get(d, :chat, [])) ++
        format_options(Map.get(d, :options, []), Map.get(d, :options_keepalive))

    {0, Enum.join(lines, "\n")}
  end

  defp render(:mediaservers, []), do: {0, "no media server in the pool"}

  defp render(:mediaservers, rows) when is_list(rows) do
    {0,
     table(
       ["server", "adapter", "url", "version", "enabled", "health", "modules"],
       rows,
       &[
         &1.name,
         to_string(&1.module),
         &1.url,
         # What the server ANSWERED, never what config.toml says: a pool whose
         # entries run different builds is exactly what this column is for.
         dash(row_fact(&1, ["server", "version"])),
         if(&1.enabled, do: "on", else: "off"),
         if(&1.healthy, do: "up", else: "down"),
         format_module_views(&1.modules)
       ]
     )}
  end

  defp render(:mediaserver, {:ok, m}) do
    lines =
      [
        "media server: #{m.name}",
        "adapter:      #{m.module}",
        "url:          #{m.url}",
        "enabled:      #{if m.enabled, do: "on", else: "off"}",
        # Named for what it is: this is the pool's own probe of the adapter channel,
        # not the health a conference rides — the module lines below carry that one.
        "health:       #{if m.healthy, do: "up", else: "down"} (pool probe)"
      ] ++
        mediaserver_status_lines(Map.get(m, :server, :unknown)) ++
        module_view_lines(m.modules)

    {0, Enum.join(lines, "\n")}
  end

  defp render(:module_list, modules) when modules == %{}, do: {0, "no module loaded"}

  defp render(:module_list, modules) when is_map(modules) do
    rows = Enum.sort_by(modules, &elem(&1, 0))

    {0,
     table(
       ["module", "version", "implementation", "commands", "exports"],
       rows,
       fn {name, m} ->
         [
           name,
           dash(m.version),
           inspect(m.module),
           to_string(length(m.commands)),
           to_string(length(m.exports))
         ]
       end
     ) <> "\n\nkelictl <module> help lists what a module contributes"}
  end

  defp render({:module_help, name, nil}, {:ok, m}) do
    {0, Enum.join(module_help_lines(name, m), "\n")}
  end

  defp render({:module_help, name, cmd}, {:ok, m}) do
    case Enum.find(m.commands, &(&1.name == cmd)) do
      nil ->
        {2,
         "error: module \"#{name}\" declares no command \"#{cmd}\" " <>
           "(kelictl #{name} help lists them)"}

      command ->
        {0, Enum.join(command_lines(command, name, String.length(command.name)), "\n")}
    end
  end

  defp render(:map, result) when is_map(result) do
    {exit_map(result), Enum.map_join(result, "\n", fn {k, v} -> "#{k}: #{fmt(v)}" end)}
  end

  # `reload-all`: one line per stage, and the exit code is the aggregate verdict — this
  # is also what `systemctl reload` prints into the journal (see reload_main/0).
  defp render(:reload_all, %{} = report) do
    lines =
      [
        "domains.toml:  " <> reload_domains_line(report),
        "scripts:       " <> reload_scripts_line(report),
        "modules:       " <> reload_modules_line(report)
      ] ++ reload_footer(report)

    {if(Kelix.Control.reload_ok?(report), do: 0, else: 1), Enum.join(lines, "\n")}
  end

  defp render(tag, :ok) when tag == :ok or tag == :mediaserver_toggle, do: {0, "ok"}
  defp render({tag, _}, :ok) when tag in [:stop, :module_reload], do: {0, "ok"}

  defp render({:domain_edit, :created}, {:ok, %{name: name, version: v}}),
    do: {0, "domain #{name} created (v#{v})"}

  defp render({:domain_edit, :added}, {:ok, %{at: at, version: v}}),
    do: {0, "rule #{at} added (v#{v})"}

  defp render({:domain_edit, :ok}, {:ok, %{version: v}}), do: {0, "ok (v#{v})"}

  defp render(:domain_delete, {:ok, %{name: name, version: v, stopped: n, purged: purged}}) do
    lines =
      ["domain #{name} deleted (v#{v}): #{n} scenario(s) asked to stop"] ++
        for {module, result} <- Enum.sort(purged), do: "  #{module}: #{purge_line(result)}"

    {0, Enum.join(lines, "\n")}
  end

  defp render(:run, {:ok, %{id: id}}),
    do: {0, "instance #{id} started (kelictl monitor; kelictl stop #{id})"}

  defp render({:debug, id, "on"}, :ok) do
    {0,
     "journal on for scenario #{id}: it is kept when the scenario ends, " <>
       "or now with `kelictl debug #{id} off` — then `kelictl debug show #{id}`"}
  end

  defp render({:debug, id, "off"}, :ok),
    do: {0, "journal of scenario #{id} written — `kelictl debug show #{id}`"}

  defp render(:triggers, []), do: {0, "no debug trigger"}

  defp render(:triggers, rules) when is_list(rules) do
    {0,
     table(
       ["domain", "script", "runs left", "time left", "filter", "set by"],
       rules,
       &[
         &1.domain,
         &1.script,
         "#{&1.remaining}/#{&1.total}",
         format_left(&1.seconds_left),
         trigger_filter_text(&1.filter),
         dash(&1.created_by)
       ]
     )}
  end

  defp render(:trigger, {:ok, rule}), do: {0, trigger_detail(rule)}

  defp render(:trigger_set, {:ok, rule}),
    do: {0, "debug trigger set\n" <> trigger_detail(rule)}

  defp render(:trigger_removed, :ok), do: {0, "debug trigger removed"}

  defp render(:traces, []), do: {0, "no journal kept"}

  defp render(:traces, rows) when is_list(rows) do
    now = DateTime.utc_now()

    {0,
     table(
       [
         "id",
         "scenario",
         "domain",
         "script",
         "origin",
         "written (UTC)",
         "instance",
         "SIP",
         "size",
         "kept for"
       ],
       rows,
       &[
         to_string(&1.id),
         dash(&1.scenario),
         dash(&1.domain),
         dash(&1.script),
         to_string(Map.get(&1, :origin, :operator)),
         Calendar.strftime(&1.written_at, "%Y-%m-%d %H:%M:%S"),
         if(&1.running, do: "running", else: "ended"),
         to_string(&1.sip_count),
         "#{&1.bytes} B",
         format_uptime(max(DateTime.diff(&1.expires_at, now, :millisecond), 0))
       ]
     )}
  end

  # The node answers the journal; drawing it is kelictl's. PlantUML goes through
  # FSL's own renderer, so `> call.puml` is a file PlantUML reads, secrets masked.
  defp render({:trace, :plantuml, _full?}, {:ok, trace}),
    do: {0, FSL.Diagram.PlantUML.render(trace.events, trace.meta) |> String.trim_trailing()}

  defp render({:trace, :ladder, full?}, {:ok, trace}),
    do: {0, Kelix.Control.Ladder.render(trace.events, trace.meta, full: full?)}

  defp render(:ok, :notfound), do: {@exit_not_found, "not found"}
  defp render(_tag, other), do: {0, fmt(other)}

  # ── monitor continuous (live push display) ────────────────────────────────────
  #
  # `kelictl monitor` is a snapshot; `continuous` stays open and redraws as
  # scenarios appear, change state or end — fed by `Kelix.Control.subscribe_monitor/1`
  # not by polling. It runs inside the live node
  # exactly like every other command (design §10.2), so `self()` here already is
  # the right subscriber pid whether that node is local or, one day, remote.
  #
  # It ends on stdin EOF (Ctrl+D) rather than a signal: Ctrl+C kills the local
  # `kelixip rpc` pipe outright, with no chance to unsubscribe or print a final
  # line — closing stdin is the one way to leave this loop from the keyboard.
  defp monitor_continuous(target) do
    case call(target, :subscribe_monitor, [self()]) do
      {:error, reason} ->
        {@exit_unavailable, "error: #{inspect(reason)}"}

      rows when is_list(rows) ->
        parent = self()
        spawn_link(fn -> watch_stdin(parent) end)
        rows_by_id = Map.new(rows, &{&1.id, &1})
        draw_monitor(rows_by_id)
        monitor_continuous_loop(target, rows_by_id)
    end
  end

  defp monitor_continuous_loop(target, rows_by_id) do
    receive do
      {:kelix_monitor, {:upsert, row}} ->
        rows_by_id = Map.put(rows_by_id, row.id, row)
        draw_monitor(rows_by_id)
        monitor_continuous_loop(target, rows_by_id)

      {:kelix_monitor, {:remove, id}} ->
        rows_by_id = Map.delete(rows_by_id, id)
        draw_monitor(rows_by_id)
        monitor_continuous_loop(target, rows_by_id)

      {:monitor_stdin, :eof} ->
        call(target, :unsubscribe_monitor, [self()])
        {0, "monitor stopped"}
    end
  end

  # A blocking read cannot be raced against the `receive` above, so it runs in its
  # own process and EOF arrives as a message like every other push does.
  defp watch_stdin(parent) do
    case IO.read(:stdio, :line) do
      line when is_binary(line) -> watch_stdin(parent)
      _eof_or_error -> send(parent, {:monitor_stdin, :eof})
    end
  end

  defp draw_monitor(rows_by_id) do
    rows = rows_by_id |> Map.values() |> Enum.sort_by(& &1.id)
    {_code, text} = render(:monitor, rows)
    clear = if IO.ANSI.enabled?(), do: IO.ANSI.clear() <> IO.ANSI.home(), else: ""
    IO.write(clear <> "kelictl monitor — live, Ctrl+D to stop\n\n" <> text <> "\n")
  end

  # ── reload-all rendering ──────────────────────────────────────────────────────

  defp reload_domains_line(%{domains: :ok, version: version}),
    do: "reloaded (v#{version})"

  defp reload_domains_line(%{domains: {:error, reason}, version: version}),
    do: "REJECTED, still v#{version} — #{fmt(reason)}"

  defp reload_scripts_line(%{scripts: scripts}) when map_size(scripts) == 0,
    do: "(none loaded)"

  defp reload_scripts_line(%{scripts: scripts}) do
    scripts
    |> Enum.sort()
    |> Enum.map_join(", ", fn {name, version} -> "#{name} v#{version}" end)
  end

  defp reload_modules_line(%{modules: modules}) when map_size(modules) == 0,
    do: "(none configured)"

  defp reload_modules_line(%{modules: modules}) do
    modules
    |> Enum.sort()
    |> Enum.map_join(", ", fn {name, outcome} -> "#{name} #{module_outcome(outcome)}" end)
  end

  defp module_outcome(:ok), do: "reloaded"
  defp module_outcome(:unchanged), do: "unchanged"
  defp module_outcome({:skipped, :restart_required}), do: "CHANGED, needs a restart"
  defp module_outcome({:skipped, :not_loaded}), do: "not loaded, needs a restart"
  defp module_outcome({:error, reason}), do: "FAILED — #{fmt(reason)}"
  defp module_outcome(other), do: fmt(other)

  # Say what a reload cannot do, at the moment it matters: an operator who edited a
  # module block gets no hint otherwise, and would take "ok" for "applied".
  defp reload_footer(%{modules: modules}) do
    if Enum.any?(modules, &match?({_name, {:skipped, _}}, &1)) do
      [
        "",
        "A module block changed but its module was kept running: reloading it would",
        "drop live state (conferences, registrations). Apply it with",
        "`systemctl restart kelixip`. config.toml is restart-only too."
      ]
    else
      []
    end
  end

  # ── module-command rendering (declaration-driven, design §8.3.6) ──────────────

  # `<module> <cmd>` is also where an unrecognised built-in lands (a mistyped or
  # over-qualified command such as `kelictl domains graceful-shutdown`), so name
  # what was not found and show the usage rather than a bare :unknown_module.
  defp render_module(name, _cmd, {:error, :unknown_module}, _target),
    do: {1, "error: \"#{name}\" is neither a kelictl command nor a loaded module\n\n" <> usage()}

  # The CLI's own failures, not a module verdict: the node did not answer, or the call
  # raised inside it. Nothing the operator's arguments can fix, and asking the registry
  # to classify it would fail the same way — so they are `unavailable` outright.
  defp render_module(_name, _cmd, {:error, {kind, _detail} = reason}, _target)
       when kind in [:unreachable, :exception],
       do: {@exit_unavailable, "error: #{inspect(reason)}"}

  # A failed command exits with the class the module **declared** for that reason
  # (FW-5): a provisioning script can tell "fix the command" from "it is not there"
  # from "it already exists" from "try again later" without parsing the message, and
  # the class is the same one the REST frontal answers with. One extra call, on the
  # failure path only.
  defp render_module(name, cmd, {:error, reason}, target),
    do:
      {exit_class(call(target, :command_error_status, [name, cmd, reason])),
       "error: #{inspect(reason)}"}

  # A command may declare what its result should look like (`render:` in its
  # describe_control/0 entry): a table with named columns for a list, a labelled
  # detail view for a map. No declaration → the raw term, as before. The hint comes
  # from the target's registry, so the CLI stays module-agnostic — it formats what
  # the module declared, it never interprets.
  defp render_module(name, cmd, {:ok, value}, target),
    do: {0, render_hinted(value, render_hint(target, name, cmd))}

  defp render_module(_name, _cmd, other, _target), do: {0, fmt(other)}

  # The declared status, classified into the exit codes kelictl already uses. `2` keeps
  # its meaning — a usage error and a refused argument are the same thing to whoever
  # has to fix the command line — and each of the others is a case an operator acts on
  # differently. A status no class claims stays the generic `1`.
  defp exit_class(status) when status in 200..299, do: 0
  defp exit_class(status) when status in [400, 422], do: 2
  defp exit_class(404), do: @exit_not_found
  defp exit_class(409), do: @exit_conflict
  defp exit_class(status) when status in 500..599, do: @exit_unavailable
  defp exit_class(_status), do: 1

  defp render_hint(target, module, cmd) do
    case call(target, :module_commands, [module]) do
      {:ok, %{commands: commands}} ->
        Enum.find_value(commands, fn c -> c.name == cmd && Map.get(c, :render) end)

      _ ->
        nil
    end
  end

  defp render_hinted(value, nil), do: fmt(value)

  defp render_hinted([], %{kind: :table}), do: "(none)"

  defp render_hinted(rows, %{kind: :table} = hint) when is_list(rows) do
    labels = Map.get(hint, :labels, %{})
    columns = Map.get(hint, :columns) || derived_columns(rows)
    table_of(rows, columns, labels, [], Map.get(hint, :first, %{}), Map.get(hint, :truncate, %{}))
  end

  defp render_hinted(map, %{kind: :detail} = hint) when is_map(map) do
    labels = Map.get(hint, :labels, %{})
    nested = Map.get(hint, :nested, %{})
    fields = detail_fields(map, Map.get(hint, :fields, [])) -- Map.get(hint, :hide, [])
    width = fields |> Enum.map(&String.length(humanize(&1))) |> Enum.max(fn -> 0 end)

    Enum.map_join(fields, "\n", fn name ->
      label = String.pad_trailing(humanize(name) <> ":", width + 2)

      case field_layout(field(map, name), [name], labels, Map.get(nested, name, %{})) do
        {:block, text} -> String.trim_trailing(label) <> "\n" <> indent(text)
        {:inline, text} -> label <> text
      end
    end)
  end

  defp render_hinted(value, _hint), do: fmt(value)

  # How one field of a detail view is laid out. A value that cannot honestly fit a
  # line gets a block of its own under the label — that is the whole difference
  # between a readable roster and an inspected term. Everything else stays inline, so
  # the common case is still one field per line.
  defp field_layout(value, path, labels, nested) do
    cond do
      # a list of uniform maps (the participants of a conference) reads as a table,
      # for the same reason `conference.list` does
      rows?(value) ->
        columns = Map.get(nested, :columns) || derived_columns(value)
        {:block, table_of(value, columns, labels, path)}

      # a map keyed by something that is *data* (per-media negotiation, per-media
      # statistics): one line per key, which a single k=v line cannot show
      map_of_maps?(value) ->
        {:block, keyed_block(value, path, labels)}

      true ->
        {:inline, detail_value(value, path, labels)}
    end
  end

  # `path` prefixes the label lookup, so a nested table's columns are declared the
  # way every other field is — `"participants.state"`. `first` names, for a column
  # holding a list of maps, the key to show from its first entry; the rest of the
  # list is counted, not printed. `truncate` caps a column's width: a longer cell is
  # cut and ends with an ellipsis.
  defp table_of(rows, columns, labels, path, first \\ %{}, truncate \\ %{}) do
    table(columns, rows, fn row ->
      Enum.map(columns, fn column ->
        field(row, column)
        |> column_cell(column, path, labels, Map.get(first, column))
        |> dash()
        |> clip(Map.get(truncate, column))
      end)
    end)
  end

  defp clip(text, width) when is_integer(width) and width > 0 do
    if String.length(text) > width, do: String.slice(text, 0, width - 1) <> "…", else: text
  end

  defp clip(text, _width), do: text

  defp column_cell([head | rest], column, path, labels, key)
       when is_map(head) and is_binary(key) do
    text = cell(field(head, key), path ++ [column, key], labels)
    if rest == [], do: text, else: "#{text} (+#{length(rest)})"
  end

  defp column_cell(value, column, path, labels, _key), do: cell(value, path ++ [column], labels)

  # Columns a hint did not declare: every key the rows carry, sorted. A module gets a
  # readable table without declaring one; declaring `columns:` is how it says *which*
  # fields, and in what order.
  defp derived_columns(rows) do
    rows
    |> Enum.flat_map(fn row -> Enum.map(row, fn {k, _v} -> to_string(k) end) end)
    |> Enum.uniq()
    |> Enum.sort()
  end

  # One line per key, the keys aligned. The outer key is data (a media name), so it
  # is **not** part of the label path: `"medias.codec"` is declared once, not once
  # per media.
  defp keyed_block(map, path, labels) do
    entries = Enum.sort_by(map, fn {k, _v} -> to_string(k) end)
    width = entries |> Enum.map(fn {k, _v} -> String.length(to_string(k)) end) |> Enum.max()

    Enum.map_join(entries, "\n", fn {k, v} ->
      String.pad_trailing(to_string(k), width) <> "  " <> detail_value(v, path, labels)
    end)
  end

  defp rows?([_ | _] = list), do: Enum.all?(list, &(is_map(&1) and not is_struct(&1)))
  defp rows?(_value), do: false

  defp map_of_maps?(%{} = map) when not is_struct(map) do
    map_size(map) > 0 and Enum.all?(map, fn {_k, v} -> is_map(v) and not is_struct(v) end)
  end

  defp map_of_maps?(_value), do: false

  # Declared order first — that is the hint's whole point — then whatever else the
  # result carries (a module may merge extra keys, e.g. participant statistics).
  defp detail_fields(map, declared) do
    all = map |> Map.keys() |> Enum.map(&to_string/1)
    declared = Enum.filter(declared, &(&1 in all))
    declared ++ Enum.sort(all -- declared)
  end

  # Result maps are atom-keyed but the hint travels as strings (it must survive
  # both the RPC and the JSON of GET /modules): match on the printed name rather
  # than minting atoms on the CLI side.
  defp field(map, name) do
    case Enum.find(map, fn {k, _v} -> to_string(k) == name end) do
      {_k, v} -> v
      nil -> nil
    end
  end

  defp detail_value([], _path, _labels), do: "(none)"

  defp detail_value(list, path, labels) when is_list(list),
    do: Enum.map_join(list, ", ", &sub_value(&1, path, labels))

  defp detail_value(%DateTime{} = dt, path, labels), do: dash(scalar(dt, path, labels))

  # a nested map (video, layout, codecs…) fits one line as k=v pairs
  defp detail_value(%{} = map, path, labels) when not is_struct(map) do
    map
    |> Enum.sort_by(fn {k, _v} -> to_string(k) end)
    |> Enum.map_join(" ", fn {k, v} ->
      "#{k}=#{sub_value(v, path ++ [to_string(k)], labels)}"
    end)
  end

  defp detail_value(value, path, labels), do: dash(scalar(value, path, labels))

  # A table cell is one line by construction, so a value that would block is
  # compacted instead: `;` between the entries of a map, `,` between the items of a
  # list. Nothing here may emit a newline.
  defp cell([], _path, _labels), do: nil

  defp cell(%DateTime{} = dt, path, labels), do: scalar(dt, path, labels)

  defp cell(%{} = map, path, labels) when not is_struct(map) do
    map
    |> Enum.sort_by(fn {k, _v} -> to_string(k) end)
    |> Enum.map_join(";", fn {k, v} -> "#{k}=#{sub_value(v, path ++ [to_string(k)], labels)}" end)
  end

  defp cell(list, path, labels) when is_list(list),
    do: Enum.map_join(list, ",", &sub_value(&1, path, labels))

  defp cell(value, path, labels), do: scalar(value, path, labels)

  defp sub_value(list, path, labels) when is_list(list),
    do: Enum.map_join(list, ",", &sub_value(&1, path, labels))

  defp sub_value(%DateTime{} = dt, path, labels), do: scalar(dt, path, labels)

  # One level deeper than an inline k=v pair: parenthesised, or the inner pairs would
  # read as belonging to the enclosing map.
  defp sub_value(%{} = map, path, labels) when not is_struct(map),
    do: "(" <> detail_value(map, path, labels) <> ")"

  defp sub_value(value, path, labels), do: scalar(value, path, labels)

  # One displayable value. An enum integer gets the human name its command declared
  # (`labels: %{"video.size" => %{"6" => "hd720p"}}`); a timestamp loses its
  # microseconds — the operator reads `hd720p`, the API keeps the 6.
  defp scalar(nil, _path, _labels), do: nil

  defp scalar(%DateTime{} = dt, _path, _labels),
    do: dt |> DateTime.truncate(:second) |> to_string()

  defp scalar(value, path, labels) when is_binary(value) or is_atom(value) or is_number(value) do
    case Map.get(labels, Enum.join(path, ".")) do
      nil -> to_string(value)
      names -> Map.get(names, to_string(value), to_string(value))
    end
  end

  # A positional aggregate — an address pair, say. Shown as its elements rather than
  # as Elixir syntax; it is deliberately *not* rendered as `host:port`, since what the
  # positions mean is the module's knowledge and not the CLI's.
  defp scalar(value, path, labels) when is_tuple(value) do
    "(" <> (value |> Tuple.to_list() |> Enum.map_join(", ", &scalar(&1, path, labels))) <> ")"
  end

  defp scalar(value, _path, _labels), do: inspect(value)

  defp humanize(name), do: name |> String.replace("_", " ") |> String.capitalize()

  # The whole surface of one module, rendered from its own declaration: the commands
  # an operator can run (with their REST route, so the two frontals are visibly the
  # same thing) and the facades a script imports.
  defp module_help_lines(name, m) do
    header = "#{name}#{if m.version, do: " #{m.version}", else: ""} (#{inspect(m.module)})"

    commands =
      case m.commands do
        [] ->
          ["", "commands: none — this module contributes no control command"]

        cmds ->
          width = cmds |> Enum.map(&String.length(&1.name)) |> Enum.max()
          ["", "commands:"] ++ Enum.flat_map(cmds, &command_lines(&1, name, width))
      end

    exports =
      case m.exports do
        [] -> []
        list -> ["", "facades (import #{inspect(m.module)}):", "  " <> format_exports(list)]
      end

    [header] ++ commands ++ exports
  end

  # `*` marks a required argument — the CLI form is `name=value` tokens, so the arg
  # names are the whole calling convention. The REST route is shown next to it because
  # both frontals come from this one declaration (§10).
  defp command_lines(cmd, module_name, width) do
    [
      "  #{String.pad_trailing(cmd.name, width)}  " <>
        "[#{format_methods(cmd)} /modules/#{module_name}#{cmd.path}]",
      "      args: #{format_command_args(cmd)}",
      "      #{cmd.help}"
    ] ++ arg_help_lines(cmd)
  end

  # An argument whose value has a vocabulary of its own declares it (`help:` in its
  # entry, one line or several): a mosaic name, an enum, a compact syntax. Printed
  # under the command, indented below the argument's name — the CLI knows nothing
  # about what it is showing, which is the point (§8.3.7).
  defp arg_help_lines(%{args: args}) when is_list(args) do
    Enum.flat_map(args, fn arg ->
      case List.wrap(Map.get(arg, :help)) do
        [] ->
          []

        [first | rest] ->
          pad = String.duplicate(" ", String.length(arg.name) + 8)
          ["      #{arg.name}: #{first}" | Enum.map(rest, &(pad <> &1))]
      end
    end)
  end

  defp arg_help_lines(_cmd), do: []

  defp format_methods(cmd),
    do: Enum.map_join(cmd.methods, "|", &String.upcase(to_string(&1)))

  defp format_command_args(%{args: []}), do: "(none)"

  defp format_command_args(%{args: args}) do
    Enum.map_join(args, " ", fn a ->
      if Map.get(a, :required, false), do: "#{a.name}*", else: a.name
    end)
  end

  defp format_exports(exports) do
    Enum.map_join(exports, ", ", fn
      {fun, arity} -> "#{fun}/#{arity}"
      other -> inspect(other)
    end)
  end

  # A function block: absent = the function is not served on this domain. Present,
  # it is the script plus whatever tuning the domain overrode.
  defp format_function(nil), do: "(disabled)"

  defp format_function(cfg) when is_map(cfg) do
    Enum.map_join(Enum.sort(cfg), " ", fn {k, v} -> "#{k}=#{v}" end)
  end

  # One line per SUBSCRIBE rule and one for PUBLISH, per event package. Within a
  # package the SUBSCRIBE rules are first-match-wins, like the dial-plan, so they
  # are listed in their order with the pattern each one matches.
  defp format_presence(blocks) do
    rows = Enum.flat_map(blocks, &presence_rows/1)
    pw = rows |> Enum.map(&String.length(elem(&1, 0))) |> Enum.max(fn -> 0 end)
    mw = rows |> Enum.map(&String.length(elem(&1, 1))) |> Enum.max(fn -> 0 end)

    for {package, method, script} <- rows,
        do:
          "  #{String.pad_trailing(package, pw)} #{String.pad_trailing(method, mw)} -> " <>
            format_presence_script(script)
  end

  defp presence_rows(b) do
    subscribe =
      for {rule, i} <- Enum.with_index(subscribe_rules(b.subscribe), 1),
          do: {b.event_package, "SUBSCRIBE #{i}. #{rule.pattern || "(default)"}", rule}

    subscribe ++ [{b.event_package, "PUBLISH", b.publish}]
  end

  # A node older than the SUBSCRIBE rules sends one script, not a list.
  defp subscribe_rules(rules) when is_list(rules), do: rules
  defp subscribe_rules(%{} = script), do: [Map.put(script, :pattern, nil)]

  # A package with no `publish` script: the method is not served on it, and the
  # router answers 405. Printed, because an operator wondering why their PUBLISH
  # is refused reads this view first.
  defp format_presence_script(nil), do: "(not served)"

  defp format_presence_script(%{script: script} = entry),
    do: "#{script}  #{format_script_module(entry)}"

  # Numbered, because the dial-plan is first-match-wins: the position *is* the
  # semantics, and "which rule caught this call" is the usual question. The module
  # is printed next to the script because it is the file's `defmodule`, not its
  # name, that decides what runs — two rules showing the same module is a bug the
  # operator can now see here.
  defp format_dial_plan(rules) do
    patterns = Enum.map(rules, &(&1.pattern || "(default)"))
    pw = patterns |> Enum.map(&String.length/1) |> Enum.max(fn -> 0 end)
    sw = rules |> Enum.map(&String.length(&1.script)) |> Enum.max(fn -> 0 end)

    patterns
    |> Enum.zip(rules)
    |> Enum.with_index(1)
    |> Enum.map(fn {{pattern, r}, i} ->
      "  #{i}. #{String.pad_trailing(pattern, pw)} -> " <>
        "#{String.pad_trailing(r.script, sw)}  #{format_script_module(r)}" <>
        format_idle_timeout(Map.get(r, :idle_timeout))
    end)
  end

  # The keepalive script answers an OPTIONS to the domain itself and is no rule: it
  # is shown apart, unnumbered, so the numbers are the ones an edit takes.
  defp format_options([], nil), do: ["options:       (core answer)"]

  defp format_options(rules, keepalive) do
    ["options:"] ++
      if(keepalive, do: ["  keepalive -> #{format_presence_script(keepalive)}"], else: []) ++
      format_dial_plan(rules)
  end

  # A chat rule's silence before its conversation ends; a call rule has none.
  defp format_idle_timeout(seconds) when is_integer(seconds), do: "  idle #{seconds}s"
  defp format_idle_timeout(_), do: ""

  # A script the registry has never loaded has no module yet — say so rather than
  # printing a blank, which would read as "no module" instead of "not loaded".
  # No separate version: the module name already ends in `.V<n>` — that suffix IS
  # the version, and printing it twice reads as two different numbers.
  defp format_script_module(%{module: mod} = r),
    do: "[#{mod}#{format_staleness(Map.get(r, :stale))}]"

  defp format_script_module(_), do: "[not loaded]"

  # Absent/false = the module was compiled from the file as it stands. The others say
  # what a `kelictl domain reload-script <name>` would change, in the operator's terms.
  defp format_staleness(:changed), do: " — file changed since load"
  defp format_staleness(:missing), do: " — file missing"
  defp format_staleness(:unknown), do: " — file unstamped"
  defp format_staleness(_), do: ""

  defp domain_registrations_block(%{domain: domain, registrations: []}),
    do: "#{domain}\n  (no registration)"

  defp domain_registrations_block(%{domain: domain, registrations: rows}) do
    body =
      table(
        ["aor", "contacts", "expires", "bindings"],
        rows,
        &[
          &1.aor,
          to_string(length(&1.contacts)),
          # the soonest, i.e. when this AOR starts losing a way to be reached
          dash(format_expires(soonest_expiry(&1.contacts))),
          Enum.map_join(&1.contacts, ", ", fn c -> c.uri end)
        ]
      )

    domain <> "\n" <> indent(body)
  end

  defp indent(text), do: text |> String.split("\n") |> Enum.map_join("\n", &("  " <> &1))

  defp registration_block(row) do
    header = ["aor:          #{row.aor}@#{row.domain}", "contacts:     #{length(row.contacts)}"]

    Enum.join(header ++ Enum.flat_map(Enum.with_index(row.contacts, 1), &contact_lines/1), "\n")
  end

  defp contact_lines({c, i}) do
    ["  #{i}. #{c.uri}"] ++
      for {label, value} <- [
            {"expires", format_expiry(c)},
            {"source", c.source},
            {"transport", c.transport},
            {"instance", c.instance},
            {"reg-id", c.reg_id},
            {"methods", c.methods},
            {"user-agent", c.user_agent},
            {"call-id", c.callid},
            {"cseq", c.cseq}
          ],
          value not in [nil, ""],
          do: "     " <> String.pad_trailing(label <> ":", 12) <> to_string(value)
  end

  # "in 5m40s (2026-08-02T12:34:56Z)": the remaining time is the operator question,
  # the absolute instant is what a log line will carry.
  defp format_expiry(%{expires_in: nil, expires_at: nil}), do: nil
  defp format_expiry(%{expires_in: nil, expires_at: at}), do: to_string(at)
  defp format_expiry(%{expires_in: 0}), do: "expired"

  defp format_expiry(%{expires_in: secs, expires_at: at}),
    do: "in #{format_expires(secs)}#{if at, do: " (#{at})", else: ""}"

  defp soonest_expiry([]), do: nil

  defp soonest_expiry(contacts) do
    contacts |> Enum.map(& &1.expires_in) |> Enum.reject(&is_nil/1) |> Enum.min(fn -> nil end)
  end

  defp format_expires(nil), do: nil
  defp format_expires(0), do: "expired"
  defp format_expires(s) when s < 3600, do: "#{div(s, 60)}m#{rem(s, 60)}s"
  defp format_expires(s), do: "#{div(s, 3600)}h#{rem(div(s, 60), 60)}m"

  # What a module driving this media server says about it. In the list only its
  # `status` fits a column (`mcu=up`); `show` prints the whole view, one line per
  # module. Rendered from whatever the module returned, so a new one needs no CLI
  # change.
  defp format_module_views(views) when views == %{}, do: "-"

  defp format_module_views(views) do
    Enum.map_join(Enum.sort(views), ", ", fn {name, view} ->
      case Map.get(view, :status) do
        nil -> to_string(name)
        status -> "#{name}=#{status}"
      end
    end)
  end

  defp module_view_lines(views) do
    for {name, view} <- Enum.sort(views),
        do: String.pad_trailing("#{name}:", 14) <> format_summary(view)
  end

  # One line per module that reports state of its own (`mcu: 2 conferences, …`).
  # Rendered from whatever the module returned, so a new module needs no CLI change.
  defp module_status_lines(status) when is_map(status) do
    for {name, summary} <- Enum.sort_by(status, &elem(&1, 0)) do
      String.pad_trailing("#{name}:", 17) <> format_summary(summary)
    end
  end

  defp module_status_lines(_status), do: []

  defp format_summary(summary) when is_map(summary) do
    Enum.map_join(summary, ", ", fn {k, v} -> "#{k} #{fmt(v)}" end)
  end

  defp format_summary(other), do: fmt(other)

  defp exit_map(result), do: if(Enum.all?(result, fn {_k, v} -> v == :ok end), do: 0, else: 1)

  defp fmt(:ok), do: "ok"
  defp fmt({:error, reason}), do: "error: #{inspect(reason)}"
  defp fmt(v) when is_binary(v), do: v
  defp fmt(v), do: inspect(v)

  # An empty FSM cell reads as a missing column; a dash reads as "nothing yet".
  defp dash(""), do: "-"
  defp dash(nil), do: "-"
  defp dash(v), do: to_string(v)

  # Column-aligned, because an unpadded 7-column FSM table is unreadable in a
  # terminal. Widths come from the content, so a narrow table stays narrow.
  defp table(headers, rows, to_cells) do
    cells = [headers | Enum.map(rows, to_cells)]

    widths =
      cells
      |> Enum.zip_with(fn column -> Enum.map(column, &String.length/1) |> Enum.max() end)

    cells
    |> Enum.map_join("\n", fn row ->
      row
      |> Enum.zip(widths)
      |> Enum.map_join("  ", fn {cell, w} -> String.pad_trailing(cell, w) end)
      |> String.trim_trailing()
    end)
  end

  # ── the media server's self-description (GET /status/general) ───────────────
  #
  # Rendered from the decoded body as the server answered it. Nothing here
  # reinterprets a capability: a controller-side rewriting of a codec list is a
  # copy, and a copy drifts.

  defp mediaserver_status_lines(:unknown),
    do: ["", "server:       unknown (this media server does not describe itself)"]

  defp mediaserver_status_lines(status) when is_map(status) do
    [
      "",
      "server:       " <> server_identity(status),
      "ffmpeg:       " <> dash(server_fact(status, ["server", "ffmpeg"]))
    ] ++
      codec_lines(status) ++
      [
        "hardware:     VAAPI " <>
          yes_no(server_fact(status, ["capabilities", "hardware", "vaapi"])),
        "text:         " <> text_transports(status),
        "bfcp:         " <> yes_no(server_fact(status, ["capabilities", "bfcp"])),
        "encryption:   " <> names(server_fact(status, ["security", "modes"]), ", "),
        "sdes suites:  " <> names(server_fact(status, ["security", "sdesSuites"]), " "),
        "dtls:         " <> dtls_line(status)
      ] ++
      profile_lines(status) ++
      [
        "rtp ports:    " <> rtp_ports(status),
        "websocket:    " <> dash(server_fact(status, ["network", "websocketUrl"])),
        "event queues: " <> event_queues(status),
        "load:         " <> load_line(status)
      ]
  end

  defp mediaserver_status_lines(_), do: []

  defp server_identity(status) do
    version = server_fact(status, ["server", "version"])
    host = server_fact(status, ["server", "hostname"])
    pid = server_fact(status, ["server", "pid"])
    secs = server_fact(status, ["server", "uptimeSecs"])

    up = if is_integer(secs), do: ", up #{format_uptime(secs * 1000)}", else: ""
    who = Enum.reject([host, pid && "pid #{pid}"], &(&1 in [nil, ""]))

    "mediaserver #{dash(version)}#{up}" <>
      if(who == [], do: "", else: " (#{Enum.join(who, ", ")})")
  end

  # The two directions on two lines each, never merged. They are NOT the same
  # list: the server decodes codecs it cannot encode (VP6), so a controller
  # reading only one of them ends up asking for a stream the server cannot make.
  defp codec_lines(status) do
    for media <- ["audio", "video"], direction <- ["decode", "encode"] do
      String.pad_trailing("#{media} #{direction}:", 14) <>
        names(server_fact(status, ["capabilities", media, direction]), " ")
    end
  end

  defp text_transports(status) do
    t = server_fact(status, ["capabilities", "text"]) || %{}

    "rfc4103 #{yes_no(t["rfc4103"])} (redundancy #{yes_no(t["rfc4103Redundancy"])}), " <>
      "rfc8865 #{yes_no(t["rfc8865"])}, websocket #{yes_no(t["websocket"])}"
  end

  defp dtls_line(status) do
    d = server_fact(status, ["security", "dtls"]) || %{}

    if d["available"] == true do
      suite = dash(d["srtpSuite"])
      fp = d["fingerprintSha256"]

      suite <> if(fp in [nil, ""], do: "", else: ", fingerprint SHA-256 #{fp}")
    else
      "unavailable (no readable certificate on the server)"
    end
  end

  # One line per profile, the name aligned. Two ADDRESSES per profile, because
  # they differ behind NAT and that gap is the whole reason the table exists. An
  # empty bind is not a hole: it is "every interface".
  defp profile_lines(status) do
    case server_fact(status, ["network", "profiles"]) do
      [_ | _] = profiles ->
        default = server_fact(status, ["network", "defaultProfile"])

        ["profiles:"] ++
          for p <- profiles do
            mark = if p["name"] == default, do: "  (default)", else: ""

            "  " <>
              String.pad_trailing(to_string(p["name"]), 12) <>
              if p["available"] == true do
                "bind #{blank_is_any(p["bindAddress"])}  announced #{dash(p["announcedAddress"])}#{mark}"
              else
                "unavailable"
              end
          end

      _ ->
        []
    end
  end

  defp rtp_ports(status) do
    case server_fact(status, ["network", "rtpPortRange"]) do
      %{"min" => min, "max" => max} -> "#{min}-#{max}"
      _ -> "-"
    end
  end

  # The controller's own liveness contract: its long-poll on the event queue is
  # what keeps its conferences and JSR-309 sessions alive.
  defp event_queues(status) do
    case server_fact(status, ["network", "eventQueueExpiresSecs"]) do
      secs when is_integer(secs) and secs > 0 -> "#{secs} s without long-poll = destroyed"
      0 -> "expiry disarmed"
      _ -> "-"
    end
  end

  defp load_line(status) do
    l = server_fact(status, ["load"]) || %{}

    # Label first, like format_summary/1 elsewhere here — and it sidesteps
    # "1 conferences".
    "conferences #{dash(l["conferences"])}, participants #{dash(l["participants"])}, " <>
      "media sessions #{dash(l["mediaSessions"])}"
  end

  # One reader for the whole decoded body, so an absent key is "-" everywhere
  # rather than a crash on one server and a blank on another. `:unknown` (a server
  # that does not describe itself) reads exactly like a missing key.
  defp server_fact(status, path) when is_map(status), do: get_in(status, path)
  defp server_fact(_status, _path), do: nil

  # Same reader, from a row of `mediaserver list` (which carries the body under
  # `:server`). Kept distinct so neither shape is matched by accident.
  defp row_fact(row, path), do: server_fact(Map.get(row, :server, :unknown), path)

  defp names(list, sep) when is_list(list) and list != [], do: Enum.join(list, sep)
  defp names(_, _), do: "-"

  defp yes_no(true), do: "yes"
  defp yes_no(false), do: "no"
  defp yes_no(_), do: "-"

  defp blank_is_any(addr) when addr in [nil, ""], do: "* (every interface)"
  defp blank_is_any(addr), do: to_string(addr)

  defp trigger_detail(rule) do
    [
      "domain:     #{rule.domain}",
      "script:     #{rule.script}",
      "runs left:  #{rule.remaining}/#{rule.total}",
      "time left:  #{format_left(rule.seconds_left)} " <>
        "(until #{Calendar.strftime(rule.expires_at, "%Y-%m-%d %H:%M:%S")} UTC)",
      "filter:     #{trigger_filter_text(rule.filter)}",
      "set by:     #{dash(rule.created_by)} " <>
        "at #{Calendar.strftime(rule.created_at, "%Y-%m-%d %H:%M:%S")} UTC"
    ]
    |> Enum.join("\n")
  end

  defp trigger_filter_text(nil), do: "-"

  defp trigger_filter_text(filter),
    do: Enum.map_join(filter, ", ", fn {k, v} -> "#{k}=#{v}" end)

  # The two largest units that say something: `6d 3h`, `1h 42m`, `5m 10s`.
  defp format_left(seconds) do
    d = div(seconds, 86_400)
    h = div(rem(seconds, 86_400), 3_600)
    m = div(rem(seconds, 3_600), 60)
    s = rem(seconds, 60)

    cond do
      d > 0 -> "#{d}d #{h}h"
      h > 0 -> "#{h}h #{m}m"
      m > 0 -> "#{m}m #{s}s"
      true -> "#{s}s"
    end
  end

  defp format_uptime(ms) do
    s = div(ms, 1000)
    "#{div(s, 3600)}h#{rem(div(s, 60), 60)}m#{rem(s, 60)}s"
  end

  defp format_pool([]), do: "(empty)"

  defp format_pool(entries) do
    Enum.map_join(entries, ", ", fn e ->
      "#{e.name}=#{if e.enabled, do: "on", else: "off"}/#{if e.healthy, do: "up", else: "down"}"
    end)
  end

  defp format_listeners([]), do: "(none)"

  defp format_listeners(entries) do
    Enum.map_join(entries, ", ", fn l ->
      "#{l.proto}:#{l.addr}:#{l.port}#{if l.up, do: "", else: " (down)"}"
    end)
  end

  # ── node resolution ──────────────────────────────────────────────────────────

  defp resolve_node() do
    (System.get_env("KELIX_NODE") || @default_node) |> String.to_atom()
  end

  defp usage() do
    """
    usage: kelictl <command> [args]

      status                          uptime, counters, pool, node state
      monitor                         scenarios in progress
      monitor continuous              same, redrawn live until Ctrl+D
      registration list [domain]      registrations, per domain
      registration show <domain> <aor>  one AOR and its bindings, in detail
      registration remove <domain> <aor> [contact]  drop a registration
      domain list                     served domains + their properties
      domain show <domain>            one domain in detail (name or alias)
      domain reload-all               hot-reload domains.toml
      domain create <domain>          create a domain, serving nothing yet
      domain <domain> set|alias|registrar|presence|call|chat|options …
                                      edit one element (kelictl domain help)
      domain delete <domain>          delete a domain, ending its calls
      mediaserver list                the media-server pool + its state
      mediaserver show <name>         one media server in detail
      mediaserver enable|disable <name>  take a media server in/out of the pool
      stop <id>                       shut down one scenario
      run <script> <domain> [k=v…]    start a script now, with no SIP request
                                      behind it; k=v become its run_args
      debug <id> on|off               journal of a live scenario:
                                      start it now / write it now
      debug list                      the journals kept in memory
      debug show <id> [--full]        print one as a ladder, with each
                                      message's text if --full
      debug show <id> --format-puml   print one as PlantUML
      debug trigger list|show|set|remove …
                                      journal the next runs of a script
                                      (kelictl debug help)
      reload-all                      reload domains.toml + the scripts + the
                                      module configs that can be applied live
                                      (what systemctl reload runs; config.toml
                                      is restart-only)
      reload-script [--notify] <name…>  reload scenario script(s)
      module list                     loaded modules, their commands and facades
      module reload <name>            reload a module's config
      log-level <lvl>                 set the runtime log level
      drain                           answer 503 to OPTIONS: leave the
                                      upstream rotation, keep serving
                                      what is already in flight
      undrain                         back in service (OPTIONS -> 200)
      graceful-shutdown               drain, let upstream notice, then stop
      <module> help [<cmd>]           the commands a module contributes, or
                                      one of them with its arguments' help
      <module> <cmd…> [args…]         a module-contributed command (the command
                                      may be several words: `queue member add`)
      help [<topic>]                  this list, or one topic in detail

    topics: #{Enum.join(@help_topics, ", ")}
            (`kelictl help registration` = `kelictl registration help`)
    """
  end

  # ── help topics ──────────────────────────────────────────────────────────────

  defp unknown_topic(topic) do
    "no help topic \"#{topic}\" — topics: #{Enum.join(@help_topics, ", ")}\n" <>
      "(a module's own commands are `kelictl <module> help`)"
  end

  defp help_topic("registration") do
    """
    kelictl registration — the location service (usrloc) of the registrar module

      registration list [domain]                    [GET /registrations]
                                                    [GET /domains/<domain>/registrations]
          Registrations, one section per served domain, or one domain only.
      registration show <domain> <aor>              [GET /domains/<domain>/registrations/<aor>]
          One AOR and its bindings, in detail.
      registration remove <domain> <aor> [contact]  [DELETE /domains/<domain>/registrations/<aor>]
          Drop every binding of the AOR, or only <contact> (?contact= over REST).

    An AOR is unique only WITHIN a domain, so the domain is part of the address and
    not a filter on it: `show` and `remove` take <domain> <aor>, and `list` groups
    its answer per domain. With no argument, `list` prints one section per SERVED
    domain — including the empty ones, because "served, empty" and "not served at
    all" are what an operator is usually trying to tell apart. <domain> is resolved
    the way inbound traffic is (name or alias, case-insensitively), so the host seen
    on the wire is a valid argument; an unserved one answers `no such domain`.

    <aor> is the user part (alice), or the full alice@example.com copied out of a log
    — in which case its domain part must be that same domain rather than being
    silently ignored. There is deliberately no form that removes an AOR from every
    domain at once.

    `show` prints what the registrar stored, not just the URI: `expires` both ways,
    the transport, the RFC 5626/3840 identity the handset sent (instance, reg-id,
    methods), and `source` — where the REGISTER actually came from, which behind a
    NAT is NOT what the contact URI says, and the usual reason a call to a registered
    phone never arrives. A field the handset did not send gets no line.

    Full documentation: docs/kelixip/modules/registrar.md
    """
  end

  defp help_topic("domain") do
    """
    kelictl domain — the served domains, their functions and their dial-plan

      domain list                 [GET /domains]        served domains + counters
      domain show <domain>        [GET /domains/<domain>]  one domain in detail
      domain reload-all           [POST /domains/reload]   hot-reload domains.toml
      domain delete <domain> [--version N] [--admin NAME]
                                  [DELETE /domains/<domain>]  delete a domain

    Editing a domain, one element per command. <rule> is a dial pattern, or
    `default` for the catch-all; <n> and <m> are rule numbers as `show` prints them.
    Every edit takes --version N and --admin NAME too. The REST API has one route
    per command (docs/kelixip/rest-api.md, "Editing domains").

      domain create <domain> [aliases=a,b] [max_calls=N]
      domain <domain> set max_calls=N|none
      domain <domain> alias add|remove <host>
      domain <domain> registrar set script=X [default_expires=N|none]
                                [min_expires=N|none] [keepalive_period=N|none]
      domain <domain> registrar remove
      domain <domain> presence add <package> subscribe=X [publish=Y]
      domain <domain> presence set <package> [subscribe=X] [publish=Y|none]
      domain <domain> presence remove <package>
      domain <domain> call|chat|options add <rule> script=X [at=N]
      domain <domain> call|chat|options update <n> [pattern=P|default] [script=X]
      domain <domain> call|chat|options move <n> to=<m>
      domain <domain> call|chat|options remove <n>
      domain <domain> presence <package> subscribe add|update|move|remove …
      domain <domain> options keepalive set script=X
      domain <domain> options keepalive remove

    A chat rule also takes idle_timeout=N. `add` puts the rule just before the
    catch-all unless at=N says where; the answer gives its number. `set` changes
    only what it is given, and `none` removes an optional value. `presence set
    <package> subscribe=X` replaces the SUBSCRIBE rules with the one script X.

    A rule number changes when a rule is added, moved or removed before it. `show`
    prints the version of the domains: pass it as --version N, and the edit is
    refused if anything changed since, rather than changing the wrong rule.

    `list` and `show` read the LIVE domains.toml snapshot — what the router is using right now,
    which after a rejected reload is not what is on disk (the version is in
    `kelictl status`). `show` resolves its argument against the name AND the
    aliases, case-insensitively.

    The dial-plan is printed in file order and numbered because it is
    first-match-wins: rule n is only tried if rules 1…n-1 did not match. `functions`
    lists what the domain actually serves (a function block present in the TOML =
    enabled), so an empty column means every request to that domain gets a 404.

    After each script, in brackets, is the MODULE the BEAM runs for it — the
    compiled truth next to the file name you configured, with its load version — and
    a staleness note when the file no longer matches the loaded code
    (`file changed since load`, `file missing`, `file unstamped`).

    `domain reload-all` is all-or-nothing: the file is accepted only if it parses,
    its patterns compile, and every script it names is servable. See `help reload`.

    The edits and `delete` write domains.toml themselves, and take the domain's
    name, not an alias. `create` starts from nothing: whatever a deleted domain of
    that name left is purged. `delete` is never refused because the domain is in
    use: its calls are asked to stop, its registrations and published states are
    purged.

    A write rewrites the file without its comments. It is refused, and nothing is
    applied, when the file was edited by hand and not reloaded (run `domain
    reload-all` first), when the node cannot write it, or with --version N when the
    domains changed since version N (`kelictl status`). --admin names who asked, in
    the node's log; kelictl passes your user name when it is not given.

    Full documentation: docs/kelixip/administration.md
    """
  end

  defp help_topic("mediaserver") do
    """
    kelictl mediaserver — the [mediaserver.pool.*] entries of config.toml

      mediaserver list                    [GET /mediaservers]
      mediaserver show <name>             [GET /mediaservers/<name>]
      mediaserver enable|disable <name>   [POST /mediaservers/<name>]

    Listed in config order, which is the round-robin order. Two things that read
    alike are kept apart:

      enabled  the OPERATOR switch, flipped by enable|disable and by nothing else.
               Disabling stops NEW calls and conferences landing there; what is
               already running stays until it ends.
      health   the pool's own probe (a connect/disconnect on the point-to-point
               adapter's channel, every 30 s). The `modules` column is what each
               module driving that server says about it — the mcu module holds a
               DIFFERENT control channel to the same box, so `up` on one side and
               `down` on the other is a real state, not a contradiction.

    A server the pool does not declare is `error: :unknown` on enable/disable and
    `no such media server` on show.

    Full documentation: docs/kelixip/administration.md
    """
  end

  defp help_topic("module") do
    """
    kelictl module — the loaded modules, and the commands they contribute

      module list                 [GET /modules]                  loaded modules
      module reload <name>        [POST /modules/<name>/reload]    re-apply its config
      <module> help [<cmd>]       [GET /modules/<name>]            what it contributes
      <module> <cmd> [args…]      (the route the command declares)

    A module declares its command set once (`describe_control/0`) and both frontals
    render that declaration, so a listing cannot drift from what the node serves:
    ask the node, not the source. `*` marks a required argument; the bracketed route
    is the same command over REST.

    Positional args are `name=value` tokens (true/false a boolean, digits an
    integer, a leading { or [ is JSON). QUOTE a value containing spaces —
    name='Sales weekly', muted='{"audio":true}' — the quotes reach the module intact.

    `help` is reserved on a module namespace, and so is `<module> help <cmd>`, which
    narrows the listing to one command (a whole module's surface plus every
    vocabulary is a screenful). `domain`, `mediaserver` and `module` are core nouns
    and never reach a module.

    Full documentation: docs/kelixip/modules/README.md
    """
  end

  defp help_topic("reload") do
    """
    kelictl reload-all — apply what can be applied to a running node

      reload-all                        [POST /reload-all]      everything live-applicable
      domain reload-all                 [POST /domains/reload]  domains.toml alone
      reload-script [--notify] <name…>  [POST /scripts/reload]  one or more scripts
      module reload <name>              [POST /modules/<name>/reload]  one module's config

    `reload-all` is what `systemctl reload kelixip` runs: domains.toml (domains,
    dial-plan, the registrar block), the scenario scripts whose file changed, and
    the module blocks that can change without interrupting anything.

    It is ALL-OR-NOTHING on domains.toml — accepted only if it parses, its patterns
    compile, and every script it names is servable (present in script_dir,
    compiling, handling shutdown, and not declaring a module another script owns).
    One offender and the reload is refused, naming the domain and the rule; the
    running configuration stays exactly as it was. The same check runs at boot.

    What a reload deliberately does NOT do:
      config.toml   listeners, ports, media pool, control API, log target: read once
                    at boot. Applying a change means `systemctl restart kelixip`.
      a module that cannot be reconfigured live   reloading it means restarting it,
                    which drops live state (mcu's conferences, registrar's
                    registrations). It is left running and reported
                    `CHANGED, needs a restart`, so the choice stays yours.

    `--notify` is accepted but not yet active (a roadmap refinement).

    Full documentation: docs/kelixip/administration.md
    """
  end

  defp help_topic("drain") do
    """
    kelictl drain / undrain / graceful-shutdown — taking a node out of rotation

      drain                [POST /drain]
          Answer 503 to OPTIONS: leave the upstream rotation while still serving
          everything already in flight.
      undrain              [POST /undrain]
          Back in service (OPTIONS -> 200).
      graceful-shutdown    [POST /graceful-shutdown]
          Drain, let upstream notice, then stop the node.
      stop <id>            [POST /scenarios/<id>/shutdown]
          Cooperatively shut down ONE scenario; the id is the one `monitor` prints.

    Draining is a load-balancer concern, not a SIP one: it changes what the node
    answers to the upstream's OPTIONS probe. Calls in progress are untouched — that
    is the whole point of draining before a restart.

    Full documentation: docs/kelixip/running.md
    """
  end

  defp help_topic("debug") do
    """
    kelictl debug — the journal of a live scenario

      debug <id> on        [POST /scenarios/<id>/debug {"enabled": true}]
          Start the journal of scenario <id> (the id `monitor` prints, where a
          journalled row is marked ●) now, in the middle of whatever it is
          waiting for. The SIP dialogs it already has open are traced from
          this point on.
      debug <id> off       [POST /scenarios/<id>/debug {"enabled": false}]
          Write the journal now; the scenario goes on untraced. Without `off`,
          it is written when the scenario ends. A scenario has one journal:
          once written, `on` is refused.
      debug list           [GET /traces]
          The journals kept in memory: instance, scenario, domain, script, when
          written, whether the instance still runs, SIP messages, size, how
          long it is kept.
      debug show <id> [--full]        [GET /traces/<id>, the journal as JSON]
          The journal of instance <id> as a ladder, one column per peer, the
          way sngrep draws a call. --full prints each SIP message after its
          arrow, the body decoded.
      debug show <id> --format-puml
          The same journal as PlantUML: `kelictl debug show 12 --format-puml
          > call.puml`.

    Journals are kept in memory only, [debug] trace_retention seconds after
    they are written (3600), [debug] max_traces at most (100), the oldest
    dropped first, and each cut at [debug] max_trace_bytes of message text
    (1 MiB); config.toml sets all three. A restart loses them.

    kelictl debug trigger — journal the next runs of a script

      debug trigger list [<domain>]       [GET /debug/triggers[?domain=]]
          Every rule: domain, script, runs left, time left, filter, who set it.
      debug trigger show <domain> <script>
                                          [GET /debug/triggers/<domain>/<script>]
      debug trigger set <domain> <script> count=N for=<n>m|h|d|mo
                        [caller=U | callee=U | source=IP[/len]] [--admin NAME]
                                          [PUT /debug/triggers/<domain>/<script>]
          Journal the next N runs of <script> on <domain> (its canonical name)
          started within the duration — a month is 30 days, 12 at most. At
          most one filter: caller matches the user part of From or of
          P-Asserted-Identity, callee that of To or of the Request-URI, source
          the address the request came from. User parts are compared ignoring
          case. A run no request started (`kelictl run`) only matches a rule
          without filter. One rule per script and domain: set replaces it.
          N is at most [debug] max_traces.
      debug trigger remove <domain> <script> [--admin NAME]
                                          [DELETE /debug/triggers/<domain>/<script>]

    A rule ends after its last run or when its time is up. It is kept in
    debug_triggers.json next to domains.toml, so it survives a restart; it is
    removed when its domain stops serving the script. The journals it starts
    are listed by `debug list` with origin `rule`.

    Full documentation: docs/kelixip/running.md
    """
  end

  defp help_topic(_other), do: nil

  defp usage_module(), do: "usage: kelictl module list | module reload <name>"

  defp usage_debug(),
    do:
      "usage: kelictl debug <id> on|off | debug list | " <>
        "debug show <id> [--full] [--format-puml]\n" <> usage_trigger()

  defp usage_trigger(),
    do:
      "usage: kelictl debug trigger list [<domain>] | " <>
        "debug trigger show|remove <domain> <script>\n" <>
        "       kelictl debug trigger set <domain> <script> count=N for=<n>m|h|d|mo " <>
        "[caller=U | callee=U | source=IP[/len]] [--admin NAME]"

  defp usage_registration() do
    "usage: kelictl registration list [domain] | registration show <domain> <aor> | " <>
      "registration remove <domain> <aor> [contact]"
  end

  defp usage_domain() do
    "usage: kelictl domain list | domain show <domain> | domain reload-all\n" <>
      "       kelictl domain create <domain> [aliases=a,b] [max_calls=N]\n" <>
      "       kelictl domain <domain> set|alias|registrar|presence|call|chat|options …\n" <>
      "       kelictl domain delete <domain>\n" <>
      "       (kelictl domain help for every form)"
  end

  defp domain_write_error(:not_found),
    do: {@exit_not_found, "no such domain, or no such alias, block, package or rule in it"}

  defp domain_write_error(:exists), do: {@exit_conflict, "it already exists"}

  defp domain_write_error(:conflict),
    do:
      {@exit_conflict,
       "the domains changed since the version given with --version, or while the " <>
         "command ran: read them again (kelictl domain show) and run the command again. " <>
         "Nothing was applied."}

  defp domain_write_error(:file_changed),
    do:
      {@exit_conflict,
       "domains.toml was edited by hand and not reloaded, and a write would erase that " <>
         "edit: run `kelictl domain reload-all` first. Nothing was applied."}

  defp domain_write_error({:read_only, %{path: path, reason: reason, user: user}}),
    do:
      {@exit_unavailable,
       "the node cannot write #{path} (#{file_reason(reason)}, running as #{user}): give " <>
         "the file and its directory to #{user}, or point KELIXIP_DOMAINS to " <>
         "/var/lib/kelixip/domains.toml. Nothing was applied."}

  defp domain_write_error({:write_failed, %{path: path, reason: reason}}),
    do: {1, "writing #{path} failed (#{file_reason(reason)}). Nothing was applied."}

  defp domain_write_error({:invalid, message}), do: {1, "invalid domain: #{message}"}
  defp domain_write_error({:scripts, message}), do: {1, message}

  defp domain_write_error(:no_domains_path),
    do: {1, "this node reads no domains.toml (KELIXIP_DOMAINS is not set)"}

  defp domain_write_error(other), do: {1, "error: #{inspect(other)}"}

  defp file_reason(reason) when is_atom(reason), do: "#{:file.format_error(reason)}, #{reason}"
  defp file_reason(reason), do: inspect(reason)

  defp purge_line({:ok, n}), do: "#{n} purged"
  defp purge_line(:not_loaded), do: "not loaded, nothing held"

  defp purge_line({:error, reason}),
    do: "purge FAILED (#{inspect(reason)}) — purged again when the name is created"

  defp purge_line(other), do: inspect(other)

  defp format_domains_file(%{domains_path: nil}), do: "none"

  defp format_domains_file(%{domains_path: path} = s),
    do: "#{path}, " <> writable_text(s) <> changed_text(Map.get(s, :domains_file_changed))

  defp format_domains_file(_status), do: "unknown"

  defp writable_text(%{domains_writable: true}), do: "writable"

  defp writable_text(%{domains_write_error: %{reason: r, user: u}}),
    do: "NOT writable (#{r}, node runs as #{u}): domain edits will fail"

  defp writable_text(_status), do: "unknown"

  defp changed_text(true),
    do:
      "; EDITED BY HAND and not reloaded: domain edits are refused until `kelictl domain reload-all`"

  defp changed_text(_), do: ""

  defp usage_mediaserver() do
    "usage: kelictl mediaserver list | mediaserver show <name> | " <>
      "mediaserver enable|disable <name>"
  end
end
