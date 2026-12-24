defmodule Kelix.Mod.Queue.Store do
  @moduledoc """
  The queue definitions on disk: the module's source of truth, fed by kelictl
  and the API (design `docs/design/DESIGN-ACD.md`, decision 6 and §10), on the
  model of `Kelix.Mod.SipServers.Store`.

  One JSON file (`/var/lib/kelixip/queues.json` by default), read once at start
  and rewritten whole on every change. It holds definitions, members and a
  member's `autopause`, `autologin`, `webrtc` and `ext_proxy1` / `ext_proxy2`
  flags — **no runtime state**: no login, no waiting call, no counter, no
  wrap-up timer, no `invalid` reason (computed at read, `acd-proxy-exterieur.md`). The encoder names the fields
  it writes, one by one, so a field added to the struct is absent from the
  file until someone decides it belongs there.

  **Atomic on write** — a sibling `.tmp` then a rename in the same directory — so
  a node killed mid-save loses the last change and never the file.

  Reading is **tolerant per row and strict per file**: one malformed queue is
  skipped with its name logged, while a file that does not parse at all disables
  persistence for the run rather than being overwritten.
  """

  require Logger

  alias Kelix.Mod.Queue.{Definition, Member}

  # Bumped when the shape changes in a way an older node cannot read. A file
  # from a newer version is refused whole.
  @version 1

  @doc """
  The queues a file holds. `{:ok, []}` when it does not exist yet; `{:error, reason}`
  when it exists and cannot be read or parsed.
  """
  @spec load(Path.t()) :: {:ok, [Definition.t()]} | {:error, term}
  def load(path) do
    case File.read(path) do
      {:ok, body} -> decode_file(body, path)
      {:error, :enoent} -> {:ok, []}
      {:error, reason} -> {:error, reason}
    end
  end

  @doc "Write `queues` as the whole content of `path`."
  @spec save(Path.t(), [Definition.t()]) :: :ok | {:error, term}
  def save(path, queues) do
    document = %{"version" => @version, "queues" => Enum.map(queues, &encode/1)}
    tmp = path <> ".tmp"

    with {:ok, body} <- Jason.encode(document, pretty: true),
         :ok <- File.write(tmp, [body, "\n"]),
         :ok <- File.rename(tmp, path) do
      :ok
    else
      {:error, reason} -> {:error, reason}
      %Jason.EncodeError{} = err -> {:error, err}
    end
  end

  # ── encoding ─────────────────────────────────────────────────────────────────

  defp encode(%Definition{} = q) do
    q
    |> Map.from_struct()
    |> Map.update(:members, [], fn members ->
      for %Member{} = m <- members,
          do: %{
            "aor" => m.aor,
            "autopaused" => m.autopaused,
            "autologin" => m.autologin,
            "ext_proxy1" => m.ext_proxy1,
            "ext_proxy2" => m.ext_proxy2,
            "webrtc" => m.webrtc
          }
    end)
  end

  defp decode_file(body, path) do
    case Jason.decode(body) do
      {:ok, %{"queues" => rows} = document} when is_list(rows) ->
        with :ok <- check_version(Map.get(document, "version")) do
          {:ok, decode_rows(rows, path)}
        end

      {:ok, other} ->
        {:error, {:bad_document, other}}

      {:error, %Jason.DecodeError{} = err} ->
        {:error, err}
    end
  end

  defp check_version(version) when is_integer(version) and version <= @version, do: :ok
  defp check_version(other), do: {:error, {:unsupported_version, other}}

  defp decode_rows(rows, path) do
    Enum.flat_map(rows, fn row ->
      case decode(row) do
        {:ok, queue} ->
          [queue]

        {:error, reason} ->
          Logger.error(
            module: __MODULE__,
            message:
              "#{path}: queue #{inspect(name_of(row))} was not restored (#{reason}); " <>
                "the other queues are loaded — fix the entry or delete it"
          )

          []
      end
    end)
  end

  defp name_of(%{} = row), do: "#{row["slug"]}@#{row["domain"]}"
  defp name_of(_row), do: nil

  defp decode(%{} = row) do
    with {:ok, queue} <- Definition.build(Map.drop(row, ["members"])),
         {:ok, members} <- decode_members(Map.get(row, "members", [])) do
      {:ok, %Definition{queue | members: members}}
    end
  end

  defp decode(_row), do: {:error, "not a JSON object"}

  # Prepend and reverse: the members are read at start, and the naive
  # accumulation (`acc ++ [m]`) is quadratic in their number.
  defp decode_members(list) when is_list(list) do
    case Enum.reduce_while(list, {:ok, []}, fn
           %{"aor" => aor} = row, {:ok, acc} ->
             case Member.parse(aor, row) do
               {:ok, member} ->
                 member = %Member{member | autopaused: row["autopaused"] == true}

                 case Enum.find(acc, &(&1.aor == member.aor)) do
                   nil ->
                     {:cont, {:ok, [member | acc]}}

                   ^member ->
                     # Alias and canonical spellings may collapse to one AOR.
                     # Identical rows are one member; contradictory flags are not
                     # resolved by file order.
                     {:cont, {:ok, acc}}

                   _conflicting ->
                     {:halt, {:error, "conflicting duplicate member #{inspect(member.aor)}"}}
                 end

               {:error, reason} ->
                 {:halt, {:error, reason}}
             end

           other, _ ->
             {:halt, {:error, "member must be an object with an aor, got #{inspect(other)}"}}
         end) do
      {:ok, members} -> {:ok, Enum.reverse(members)}
      {:error, _} = error -> error
    end
  end

  defp decode_members(other), do: {:error, "members must be a list, got #{inspect(other)}"}
end
