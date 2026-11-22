defmodule Kelix.Mod.Queue do
  @moduledoc """
  Call queues (ACD) — design `docs/design/DESIGN-ACD.md`.

  A queue is a named object of one (ACD) domain: members (agents) and a
  distribution policy, persisted in this module's state file and fed by kelictl
  and the REST API. Lot A2 of `acd-plan.md` built the object, its members, the
  store and the control surface, one `Kelix.Mod.Queue.Server` process per
  queue; lot A4 made this module the queues' `SIP.B2bua.TargetProvider` —
  `peer/2` hands the script a peer whose hunt the queue drives, `next_target/3`
  and `attempt_ended/3` are the callbacks the framework calls on it. The agent
  login lands in A5.

  ## Configuration

      [module.queue]
      queue_file = "/var/lib/kelixip/queues.json"
      poll_ms    = 1000

  `validate_config/1` refuses the block without the `registrar`, `presence` and
  `dialog_state` modules loaded. Without `queue_file` the queues live in memory
  and a restart forgets them, which the module says at start.

  ## Control

      kelictl queue queue.create domain=acd.example.com slug=support ring_timeout=20
      kelictl queue queue.list [domain]
      kelictl queue queue.show acd.example.com support
      kelictl queue queue.update acd.example.com support wrapup=10
      kelictl queue queue.delete acd.example.com support
      kelictl queue member.add acd.example.com support alice@example.com
      kelictl queue member.rm acd.example.com support alice@example.com

  A queue follows its domain: deleting the ACD domain deletes its queues, and
  deleting a users' domain removes its users from every queue — `purge_domain/1`,
  called by the core on `kelictl domain delete`.
  """
  use GenServer
  @behaviour Kelix.Module
  @behaviour SIP.B2bua.TargetProvider
  require Logger

  alias Kelix.Mod.Queue.{Agents, Definition, Member, Server, Store}

  @servers Kelix.Mod.Queue.Servers
  @children Kelix.Mod.Queue.Children

  @config_keys ~w(module queue_file poll_ms)
  @default_poll_ms 1000
  @required_modules ~w(registrar presence dialog_state)

  # ── Kelix.Module behaviour ───────────────────────────────────────────────────

  @impl Kelix.Module
  def child_spec(_name, config) do
    %{id: __MODULE__, type: :supervisor, start: {__MODULE__, :start_tree, [config]}}
  end

  @doc false
  # The registry and the server processes first, the agents table and the service
  # after them, `:rest_for_one`: the service starts the servers and feeds the
  # agents table, and one that outlived them would answer for a queue they no
  # longer know.
  def start_tree(config) do
    Supervisor.start_link(
      [
        {Registry, keys: :unique, name: @servers},
        {DynamicSupervisor, name: @children, strategy: :one_for_one},
        {Agents, []},
        %{id: :service, start: {__MODULE__, :start_link, [config]}}
      ],
      strategy: :rest_for_one
    )
  end

  @impl Kelix.Module
  def validate_config(config) when is_map(config) do
    case Map.keys(config) -- @config_keys do
      [] ->
        with :ok <- queue_file(Map.get(config, "queue_file")),
             :ok <- poll_ms(Map.get(config, "poll_ms")),
             :ok <- required_modules() do
          :ok
        end

      unknown ->
        {:error, "[module.queue]: unknown key(s) #{Enum.join(unknown, ", ")}"}
    end
  end

  def validate_config(_), do: {:error, "block must be a table"}

  defp queue_file(nil), do: :ok
  defp queue_file(path) when is_binary(path) and path != "", do: :ok
  defp queue_file(other), do: {:error, "queue_file must be a path, got #{inspect(other)}"}

  defp poll_ms(nil), do: :ok
  defp poll_ms(n) when is_integer(n) and n > 0, do: :ok
  defp poll_ms(other), do: {:error, "poll_ms must be a positive integer, got #{inspect(other)}"}

  # The queue reads the registrar, the composite presence and the dialog feed:
  # without them it cannot decide who may take a call. Without the registry (a
  # bare unit test) there is nothing to check.
  defp required_modules do
    if Process.whereis(Kelix.ModuleRegistry) do
      Enum.find_value(@required_modules, :ok, fn name ->
        if Kelix.ModuleRegistry.lookup(name), do: nil, else: {:error, {:missing_module, name}}
      end)
    else
      :ok
    end
  end

  @impl Kelix.Module
  # The script interface: `peer/2` (lot A4), `agent_login/3` and `agent_logout/3`
  # (lot A5).
  def describe(), do: %{version: "1.0", exports: [peer: 2]}

  @queue_path "/queues/:domain/:slug"

  @impl Kelix.Module
  def describe_control() do
    key_args = [%{name: "domain", required: true}, %{name: "slug", required: true}]

    queue_args =
      for f <- Definition.fields(), f not in ["domain", "slug"], do: %{name: f, required: false}

    [
      %{
        name: "queue.create",
        rest: {:post, "/queues"},
        status: 201,
        location: @queue_path,
        errors: %{exists: 409, unknown_domain: 400},
        rw: :w,
        args: key_args ++ queue_args,
        help: "Declare a call queue of an ACD domain"
      },
      %{
        name: "queue.list",
        rest: {:get, "/queues"},
        rw: :r,
        args: [%{name: "domain", required: false}],
        render: %{kind: :table, columns: ~w(domain slug strategy members)},
        help: "List the queues, optionally of one domain"
      },
      %{
        name: "queue.show",
        rest: {:get, @queue_path},
        errors: %{not_found: 404},
        rw: :r,
        args: key_args,
        render: %{
          kind: :detail,
          fields:
            ~w(domain slug strategy ring_timeout wrapup max_wait join_empty retry autopause announce),
          nested: %{"members" => %{columns: ~w(aor autopaused)}}
        },
        help: "Show one queue: its definition and its members"
      },
      %{
        name: "queue.update",
        rest: {[:put, :patch], @queue_path},
        errors: %{not_found: 404},
        rw: :w,
        args: key_args ++ queue_args,
        help: "Change a queue; the fields not given are kept"
      },
      %{
        name: "queue.delete",
        rest: {:delete, @queue_path},
        errors: %{not_found: 404},
        rw: :w,
        args: key_args,
        help: "Delete a queue"
      },
      %{
        name: "member.add",
        rest: {:post, @queue_path <> "/members"},
        errors: %{not_found: 404, exists: 409, unknown_domain: 400},
        rw: :w,
        args:
          key_args ++
            [%{name: "aor", required: true, help: "user@domain, on a domain this node serves"}],
        help: "Add a member (agent) to a queue"
      },
      %{
        name: "member.rm",
        rest: {:delete, @queue_path <> "/members/:aor"},
        errors: %{not_found: 404},
        rw: :w,
        args: key_args ++ [%{name: "aor", required: true, help: "user@domain"}],
        help: "Remove a member from a queue"
      }
    ]
  end

  @impl Kelix.Module
  def handle_control(command, args) when is_map(args) do
    Kelix.Module.safe_call(__MODULE__, {:control, command, Map.delete(args, "args")})
  end

  # ── facades ──────────────────────────────────────────────────────────────────

  @doc "The queues of `domain`, or every queue when `domain` is nil."
  @spec queues(String.t() | nil) :: [Definition.t()] | {:error, :down | :timeout}
  def queues(domain \\ nil),
    do: Kelix.Module.safe_call(__MODULE__, {:queues, domain && String.downcase(domain)})

  @doc """
  The peer a script forwards a call to, to hunt in the queue `slug` of the
  context's (ACD) domain (design `docs/design/DESIGN-ACD.md` §5):

      case Kelix.Mod.Queue.peer(sip_ctx, "support") do
        {:ok, peer} -> b2bua_forward(req, peer, false)
        {:error, :unknown_queue} -> b2bua_reply(req, 404, "Not Found")
        {:error, :empty} -> b2bua_reply(req, 480, "Temporarily Unavailable")
      end

  The peer carries `provider: {Kelix.Mod.Queue, {domain, slug}}`, `fork:
  :serial` and `notify_progress: true`: the scenario walks the hunt, the queue
  decides who rings. `{:error, :down}` when the queue is declared but its
  server is not running, `{:error, :timeout}` when it does not answer.
  """
  @spec peer(SIP.Context.t() | map(), String.t()) ::
          {:ok, %SIP.B2bua.Peer{}} | {:error, :unknown_queue | :empty | :down | :timeout}
  def peer(ctx, slug) when is_map(ctx) and is_binary(slug) do
    domain = normalize_name(Map.get(ctx, :domain))
    slug = normalize_name(slug)
    key = {domain, slug}

    cond do
      not (is_binary(domain) and domain != "" and is_binary(slug) and slug != "") ->
        {:error, :unknown_queue}

      Server.whereis(key) != nil ->
        case Server.peer_check(key) do
          :ok ->
            {:ok,
             %SIP.B2bua.Peer{provider: {__MODULE__, key}, fork: :serial, notify_progress: true}}

          :empty ->
            {:error, :empty}
        end

      queue_declared?(domain, slug) ->
        {:error, :down}

      true ->
        {:error, :unknown_queue}
    end
  end

  defp normalize_name(nil), do: nil
  defp normalize_name(s) when is_binary(s), do: s |> String.trim() |> String.downcase()

  defp queue_declared?(domain, slug) do
    case queues(domain) do
      list when is_list(list) -> Enum.any?(list, &(&1.slug == slug))
      _ -> false
    end
  end

  # ── SIP.B2bua.TargetProvider (the queue drives the hunt, decision 1) ─────────

  @impl SIP.B2bua.TargetProvider
  def next_target(server, call, req), do: Server.next_target(server, call, req)

  @impl SIP.B2bua.TargetProvider
  def attempt_ended(server, call, outcome), do: Server.attempt_ended(server, call, outcome)

  @doc """
  Drop what a deleted domain held: the queues of an ACD domain, and the members
  whose AOR is on a users' domain — removed from every queue. `domain` is the
  canonical name, used as is: the domain is no longer served when this runs.
  `{:ok, %{queues: n, members: m}}`, or a facade error.
  """
  @spec purge_domain(String.t()) :: {:ok, map} | {:error, term}
  def purge_domain(domain) when is_binary(domain),
    do: Kelix.Module.safe_call(__MODULE__, {:purge_domain, domain})

  # ── service ──────────────────────────────────────────────────────────────────

  def start_link(config), do: GenServer.start_link(__MODULE__, config, name: __MODULE__)

  @impl GenServer
  def init(config) do
    {file, queues} = restore(Map.get(config, "queue_file"))

    state = %{
      file: file,
      poll_ms: Map.get(config, "poll_ms", @default_poll_ms),
      queues: %{},
      # {domain, slug} => the queue server's pid
      servers: %{}
    }

    {:ok, sync(state, %{state | queues: queues})}
  end

  @impl GenServer
  def handle_call({:queues, domain}, _from, state) do
    {:reply, list(state, domain), state}
  end

  def handle_call({:control, command, args}, _from, state) do
    case control(command, args, state) do
      {:ok, result, new_state} -> {:reply, {:ok, result}, state |> sync(new_state) |> persist()}
      {:ok, result} -> {:reply, {:ok, result}, state}
      {:error, _} = error -> {:reply, error, state}
    end
  end

  def handle_call({:purge_domain, domain}, _from, state) do
    domain = String.downcase(domain)

    {gone, kept} = Enum.split_with(state.queues, fn {{d, _slug}, _q} -> d == domain end)
    gone_keys = Enum.map(gone, &elem(&1, 0))

    {new_queues, removed_members} =
      Enum.reduce(kept, {state.queues, 0}, fn {key, queue}, {queues, acc} ->
        members = Enum.reject(queue.members, fn m -> Member.domain(m) == domain end)
        removed = length(queue.members) - length(members)

        if removed > 0 do
          {Map.put(queues, key, %Definition{queue | members: members}), acc + removed}
        else
          {queues, acc}
        end
      end)

    new_state = %{state | queues: Map.drop(new_queues, gone_keys)}

    Logger.info(
      module: __MODULE__,
      message:
        "domain #{domain} purged: #{length(gone_keys)} queue(s) deleted, " <>
          "#{removed_members} member(s) removed"
    )

    {:reply, {:ok, %{queues: length(gone_keys), members: removed_members}},
     state |> sync(new_state) |> persist()}
  end

  # ── commands ─────────────────────────────────────────────────────────────────

  defp control("queue.create", args, state) do
    with {:ok, queue} <- Definition.build(args),
         :ok <- known_domain(queue.domain),
         :ok <- absent(state, queue) do
      log("created", queue)
      {:ok, Definition.public(queue), put(state, queue)}
    end
  end

  defp control("queue.list", args, state) do
    domain = args["domain"] && String.downcase(args["domain"])
    {:ok, for(queue <- list(state, domain), do: listed(queue))}
  end

  defp control("queue.show", args, state) do
    with {:ok, queue} <- fetch(state, args), do: {:ok, Definition.public(queue)}
  end

  defp control("queue.update", args, state) do
    with {:ok, current} <- fetch(state, args),
         {:ok, queue} <- Definition.build(Map.drop(args, ["domain", "slug"]), current),
         :ok <- known_domain(queue.domain) do
      log("updated", queue)
      {:ok, Definition.public(queue), put(state, queue)}
    end
  end

  defp control("queue.delete", args, state) do
    with {:ok, queue} <- fetch(state, args) do
      log("deleted", queue)

      {:ok, %{domain: queue.domain, slug: queue.slug, deleted: true},
       %{state | queues: Map.delete(state.queues, key(queue))}}
    end
  end

  defp control("member.add", args, state) do
    with {:ok, queue} <- fetch(state, args),
         {:ok, member} <- Member.parse(args["aor"]),
         :ok <- known_domain(Member.domain(member)),
         :ok <- member_absent(queue, member) do
      queue = %Definition{queue | members: Enum.uniq(queue.members ++ [member])}
      Logger.info(module: __MODULE__, message: "member #{member.aor} added to #{name(queue)}")
      {:ok, Definition.public(queue), put(state, queue)}
    end
  end

  defp control("member.rm", args, state) do
    with {:ok, queue} <- fetch(state, args),
         {:ok, member} <- Member.parse(args["aor"]) do
      if Enum.any?(queue.members, &(&1.aor == member.aor)) do
        queue = %Definition{queue | members: Enum.reject(queue.members, &(&1.aor == member.aor))}

        Logger.info(
          module: __MODULE__,
          message: "member #{member.aor} removed from #{name(queue)}"
        )

        {:ok, Definition.public(queue), put(state, queue)}
      else
        {:error, :not_found}
      end
    end
  end

  defp control(command, _args, _state), do: {:error, {:unknown_command, command}}

  # ── rules ────────────────────────────────────────────────────────────────────

  # A queue names its (ACD) domain, and a member a full AOR: neither is useful on
  # a domain the node does not serve. Without the domain table (a unit test)
  # there is nothing to check.
  defp known_domain(domain) when is_binary(domain) do
    if Process.whereis(Kelix.Domains) do
      nominal = Kelix.Domains.nominal(domain)

      if Enum.any?(Kelix.Domains.current().domains, &(&1.name == nominal)),
        do: :ok,
        else: {:error, :unknown_domain}
    else
      :ok
    end
  end

  defp known_domain(_), do: {:error, :unknown_domain}

  defp absent(state, queue) do
    if Map.has_key?(state.queues, key(queue)), do: {:error, :exists}, else: :ok
  end

  defp member_absent(queue, member) do
    if Enum.any?(queue.members, &(&1.aor == member.aor)), do: {:error, :exists}, else: :ok
  end

  # ── state ────────────────────────────────────────────────────────────────────

  defp key(%Definition{domain: d, slug: s}), do: {d, s}
  defp name(%Definition{} = q), do: "#{q.slug}@#{q.domain}"

  defp fetch(state, args) do
    with d when is_binary(d) <- args["domain"],
         s when is_binary(s) <- args["slug"],
         %Definition{} = queue <- Map.get(state.queues, {String.downcase(d), String.downcase(s)}) do
      {:ok, queue}
    else
      _ -> {:error, :not_found}
    end
  end

  defp put(state, queue), do: %{state | queues: Map.put(state.queues, key(queue), queue)}

  defp list(state, domain) do
    state.queues
    |> Map.values()
    |> Enum.filter(&(is_nil(domain) or &1.domain == domain))
    |> Enum.sort_by(&{&1.domain, &1.slug})
  end

  # A list entry: the definition's identifying fields, with the member count.
  defp listed(%Definition{} = q) do
    %{domain: q.domain, slug: q.slug, strategy: q.strategy, members: length(q.members)}
  end

  defp log(what, queue) do
    Logger.info(module: __MODULE__, message: "queue #{name(queue)} #{what}")
  end

  # Bring the server processes and the agents table in line with a new set of
  # queues: a queue added or changed is started or told, a queue gone is stopped,
  # and the members the queues declare are handed to the agents table.
  defp sync(old, new) do
    gone = Map.keys(old.queues) -- Map.keys(new.queues)
    changed = for {k, q} <- new.queues, Map.get(old.queues, k) != q, do: k

    aors = for {_key, queue} <- new.queues, member <- queue.members, do: member.aor

    case Agents.sync_members(aors) do
      :ok ->
        :ok

      {:error, reason} ->
        Logger.warning(
          module: __MODULE__,
          message: "agents table not synced (#{inspect(reason)})"
        )
    end

    for key <- gone,
        pid = Map.get(old.servers, key),
        is_pid(pid),
        do: DynamicSupervisor.terminate_child(@children, pid)

    new = %{new | servers: Map.drop(new.servers, gone)}

    Enum.reduce(changed, new, fn key, acc ->
      queue = Map.fetch!(new.queues, key)

      case Server.whereis(key) do
        nil ->
          spec =
            Supervisor.child_spec(
              {Server, key: key, definition: queue, poll_ms: new.poll_ms},
              restart: :temporary
            )

          case DynamicSupervisor.start_child(@children, spec) do
            {:ok, pid} -> %{acc | servers: Map.put(acc.servers, key, pid)}
            _ -> acc
          end

        pid when is_pid(pid) ->
          Server.update(key, queue, new.poll_ms)
          %{acc | servers: Map.put(acc.servers, key, pid)}
      end
    end)
  end

  # ── persistence ──────────────────────────────────────────────────────────────

  # The path to write to, or nil when there is nothing to write: no file, or one
  # that could not be read — overwriting an unreadable file with an empty set is
  # how an operator loses every queue to a stray byte.
  defp restore(nil) do
    Logger.warning(
      module: __MODULE__,
      message: "no queue_file: queues live in memory only, a restart forgets them"
    )

    {nil, %{}}
  end

  defp restore(path) do
    case Store.load(path) do
      {:ok, queues} ->
        Logger.info(
          module: __MODULE__,
          message: "#{length(queues)} queue(s) restored from #{path}"
        )

        {path, Enum.reduce(queues, %{}, &restore_queue/2)}

      {:error, reason} ->
        Logger.error(
          module: __MODULE__,
          message:
            "#{path} could not be read (#{inspect(reason)}): its queues are NOT restored " <>
              "and the file is left untouched — fix it and restart"
        )

        {nil, %{}}
    end
  end

  # A hand-edited file can declare a queue twice; the second is refused rather
  # than allowed to shadow the first.
  defp restore_queue(queue, acc) do
    if Map.has_key?(acc, key(queue)) do
      Logger.error(
        module: __MODULE__,
        message: "queue #{name(queue)} appears twice; second ignored"
      )

      acc
    else
      Map.put(acc, key(queue), queue)
    end
  end

  # Never fatal: a queue that is defined is worth more than a file that is up to
  # date, so a failed write is logged and the command still succeeds.
  defp persist(%{file: nil} = state), do: state

  defp persist(%{file: path} = state) do
    case Store.save(path, list(state, nil)) do
      :ok ->
        state

      {:error, reason} ->
        Logger.error(
          module: __MODULE__,
          message:
            "could not write the queues to #{path} (#{inspect(reason)}): " <>
              "they are live, but a restart will not bring them back"
        )

        state
    end
  end
end
