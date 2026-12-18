defmodule Kelix.Mod.AuthDb.Users do
  require Logger
  @moduledoc """
  The subscriber table as the **registered-accounts surface** reads and writes it
  (kelescope's `/users` panel): `list/1`, `find/2`, `insert/3`, `update/3`,
  `delete/2` — plus the AOR parsing shared by the commands.

  Two promises this module keeps by construction:

  * a **row never carries the HA1**: the SELECTs name `username`, `domain` and
    only a *boolean* saying whether the HA1 column is set (`ha1_set`), so no code
    path can return or log a secret by accident;
  * the **cleartext password never reaches this module's callers' results**: it
    arrives only in `user create`/`user update`, is hashed to HA1 here
    (`H(username:realm:password)`, the algorithm of `password_hash`) and only the
    hash is written.

  Table and column names are interpolated into the SQL — they cannot be bound as
  parameters — but `Kelix.Mod.AuthDb.validate_config/1` has already refused
  anything that is not a plain SQL identifier. Values are always bound.

  The one function that touches the base is `run/2`, swappable in tests through
  the `:authdb_users_query` app env — the same injection point `lookup_ha1/2` has
  with `:ha1_lookup`, so a fake table stands in for MariaDB.
  """

  alias Kelix.Mod.AuthDb
  alias Kelix.Mod.AuthDb.Pool

  # ── the one function that touches the base ───────────────────────────────────

  @doc """
  Run `sql` with bound `params` against the subscriber DB. `{:ok, result}` /
  `{:error, reason}` — `{:error, :down}` when the pool is not running.

  In tests, `:authdb_users_query` (a `fn sql, params -> …`) replaces the pool.
  """
  @spec run(String.t(), [term]) :: {:ok, map} | {:error, term}
  def run(sql, params) do
    case Application.get_env(:kelixip, :authdb_users_query) do
      f when is_function(f, 2) -> f.(sql, params)
      _ -> query_pool(sql, params)
    end
  end

  defp query_pool(sql, params) do
    c = AuthDb.cfg()
    conn = Pool.conn()

    if Process.whereis(conn) == nil do
      log_query_failure(sql, :pool_not_running)
      {:error, :down}
    else
      timeout = Map.get(c, :call_timeout_ms, Kelix.Module.default_call_timeout_ms())

      case Pool.driver_module(c.driver).query(conn, sql, params, timeout: timeout) do
        {:ok, _result} = ok ->
          ok

        {:error, reason} = error ->
          log_query_failure(sql, reason)
          error
      end
    end
  rescue
    e ->
      log_query_failure(sql, e)
      {:error, e}
  end

  # The reason a statement failed, for the operator. The bound params are
  # never logged: they can carry the HA1, which no log may ever show.
  defp log_query_failure(sql, reason) do
    Logger.error(
      module: __MODULE__,
      message: "auth_db query failed: #{inspect(reason)}; sql: #{sql}"
    )
  end

  # ── reads ────────────────────────────────────────────────────────────────────

  @doc "Is the base answering at all? One bounded `SELECT 1`."
  @spec probe() :: :ok | {:error, term}
  def probe do
    case run("SELECT 1", []) do
      {:ok, _result} -> :ok
      {:error, reason} -> {:error, reason}
    end
  end

  @doc """
  The accounts of `domain`, or every account when `domain` is nil — one
  `%{username, domain, ha1_set}` row each, sorted. Never the HA1.
  """
  @spec list(String.t() | nil) :: {:ok, [map]} | {:error, term}
  def list(domain \\ nil) do
    c = AuthDb.cfg()

    {where, params} =
      if domain do
        {"WHERE #{c.domain_column} = #{placeholder(c.driver, 1)}", [domain]}
      else
        {"", []}
      end

    sql =
      "SELECT #{c.user_column}, #{c.domain_column}, #{ha1_set_expr(c)} FROM #{c.table} #{where} " <>
        "ORDER BY #{c.domain_column}, #{c.user_column}"

    case run(sql, params) do
      {:ok, %{rows: rows}} -> {:ok, Enum.map(rows, &row/1)}
      {:error, reason} -> {:error, reason}
    end
  end

  @doc "One account: `{:ok, row}` / `:notfound` / `{:error, reason}`. Never the HA1."
  @spec find(String.t(), String.t()) :: {:ok, map} | :notfound | {:error, term}
  def find(username, domain) when is_binary(username) and is_binary(domain) do
    c = AuthDb.cfg()

    sql =
      "SELECT #{c.user_column}, #{c.domain_column}, #{ha1_set_expr(c)} FROM #{c.table} " <>
        "WHERE #{c.user_column} = #{placeholder(c.driver, 1)} " <>
        "AND #{c.domain_column} = #{placeholder(c.driver, 2)} LIMIT 1"

    case run(sql, [username, domain]) do
      {:ok, %{rows: [row]}} -> {:ok, row(row)}
      {:ok, %{rows: []}} -> :notfound
      {:error, reason} -> {:error, reason}
    end
  end

  # ── writes ───────────────────────────────────────────────────────────────────

  @doc "Insert one account. `ha1` is the already-hashed secret — never a cleartext password."
  @spec insert(String.t(), String.t(), String.t()) :: :ok | {:error, term}
  def insert(username, domain, ha1) do
    c = AuthDb.cfg()

    sql =
      "INSERT INTO #{c.table} (#{c.user_column}, #{c.domain_column}, #{c.ha1_column}) VALUES " <>
        "(#{placeholder(c.driver, 1)}, #{placeholder(c.driver, 2)}, #{placeholder(c.driver, 3)})"

    case run(sql, [username, domain, ha1]) do
      {:ok, _result} -> :ok
      {:error, reason} -> {:error, reason}
    end
  end

  @doc """
  Update one account. `changes` holds only the columns to set — any of
  `"username"`, `"domain"`, `"ha1"` — keyed against the row `username`@`domain`.
  """
  @spec update(String.t(), String.t(), %{optional(String.t()) => term}) :: :ok | {:error, term}
  def update(username, domain, changes) when map_size(changes) > 0 do
    c = AuthDb.cfg()
    col = %{"username" => c.user_column, "domain" => c.domain_column, "ha1" => c.ha1_column}

    {sets, values} =
      changes
      |> Enum.with_index(1)
      |> Enum.map(fn {{key, value}, i} -> {"#{col[key]} = #{placeholder(c.driver, i)}", value} end)
      |> Enum.unzip()

    n = map_size(changes)

    sql =
      "UPDATE #{c.table} SET #{Enum.join(sets, ", ")} " <>
        "WHERE #{c.user_column} = #{placeholder(c.driver, n + 1)} " <>
        "AND #{c.domain_column} = #{placeholder(c.driver, n + 2)}"

    case run(sql, values ++ [username, domain]) do
      {:ok, _result} -> :ok
      {:error, reason} -> {:error, reason}
    end
  end

  @doc "Delete one account."
  @spec delete(String.t(), String.t()) :: :ok | {:error, term}
  def delete(username, domain) do
    c = AuthDb.cfg()

    sql =
      "DELETE FROM #{c.table} WHERE #{c.user_column} = #{placeholder(c.driver, 1)} " <>
        "AND #{c.domain_column} = #{placeholder(c.driver, 2)}"

    case run(sql, [username, domain]) do
      {:ok, _result} -> :ok
      {:error, reason} -> {:error, reason}
    end
  end

  # ── AOR parsing (shared by the commands) ────────────────────────────────────

  @doc """
  `"user@domain"` into its two parts, or nil when it is not one (a bare user,
  an empty part, no `@`).
  """
  @spec split_aor(term) :: {String.t(), String.t()} | nil
  def split_aor(aor) when is_binary(aor) do
    case String.split(aor, "@", parts: 2) do
      [username, domain] when username != "" and domain != "" -> {username, domain}
      _ -> nil
    end
  end

  def split_aor(_other), do: nil

  @doc """
  The `aor` argument of `user create`: the `"aor"` key, or `"username"` +
  `"domain"`. A bare `"aor"` with no `@` is completed by a `"domain"` key when
  one is present — which is what `kelictl`'s positional binding produces for
  `user create alice@example.com …` (the `@` token binds the two).
  """
  @spec aor_arg(map) :: String.t() | nil
  def aor_arg(args) when is_map(args) do
    case Map.get(args, "aor") do
      aor when is_binary(aor) and aor != "" ->
        if String.contains?(aor, "@") do
          aor
        else
          case Map.get(args, "domain") do
            domain when is_binary(domain) and domain != "" -> aor <> "@" <> domain
            _ -> aor
          end
        end

      _ ->
        case {Map.get(args, "username"), Map.get(args, "domain")} do
          {u, d} when is_binary(u) and u != "" and is_binary(d) and d != "" -> u <> "@" <> d
          _ -> nil
        end
    end
  end

  @doc "The `user@domain` of an account."
  @spec aor_of(String.t(), String.t()) :: String.t()
  def aor_of(username, domain), do: "#{username}@#{domain}"

  # ── internals ────────────────────────────────────────────────────────────────

  # The HA1 column is read only as a boolean: is a hash set. Its value is never
  # selected — a row this module builds cannot carry it.
  defp ha1_set_expr(c), do: "(#{c.ha1_column} IS NOT NULL AND #{c.ha1_column} <> '')"

  # MyXQL/Postgrex give a boolean expression back as 1/0 (mysql) or true/false
  # (postgres); anything else counts as "not set" rather than crashing a panel.
  defp row([username, domain, ha1_set]),
    do: %{username: username, domain: domain, ha1_set: truthy?(ha1_set)}

  defp truthy?(v), do: v in [true, 1, "1"]

  # MySQL binds positionally with `?`; PostgreSQL wants the parameter's own
  # number (`$1`, `$2`, …) — same split as Kelix.Mod.AuthDb.lookup_ha1/2.
  defp placeholder(:postgres, index), do: "$#{index}"
  defp placeholder(_mysql, _index), do: "?"
end
