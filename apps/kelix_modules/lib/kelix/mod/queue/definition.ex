defmodule Kelix.Mod.Queue.Member do
  @moduledoc """
  One member (agent) of a queue: a full AOR — `alice@example.com` for a local
  agent, on a domain this node serves — plus the flags that live in the state
  file (design `docs/design/DESIGN-ACD.md` §4, decision 6):

    * `autopaused` — the queue's own pause flag;
    * `autologin` — the agent's login mode (lot A5): when `true` a REGISTER
      logs the agent in (register = login, `register-agent.exs`); when `false`
      (the default) the login is the SUBSCRIBE to the queue
      (`subscribe-agent.exs`);
    * `ext_proxy1` / `ext_proxy2` — the slugs of the `sip-proxy` servers of the
      queue's domain an **external** agent sits behind
      (`docs/design/acd-proxy-exterieur.md`): a member with `ext_proxy1` is
      reached through that proxy, not through the registrar, and its presence
      is read on the queue's domain, where the proxy reports it. `ext_proxy2`
      is the fallback. A member without `ext_proxy1` is a local agent,
      unchanged;
    * `webrtc` — whether the agent's device is known to do WebRTC (default
      `true`). When a call reaches the queue through a media server with an
      offer-profile ladder (the SBB's `:profile` option, `webrtc-gw.exs`
      style), the ACD stamps the flag on each attempt: a member with
      `webrtc: false` is offered plain SIP/RTP straight away instead of being
      offered WebRTC first and falling back on a 488. The flag is inert when
      no offer is generated (a signalling relay).

  Login, presence, call occupancy and wrap-up are runtime state and never
  reach the file.
  """

  alias Kelix.Mod.Queue.Agents

  defstruct aor: nil,
            autopaused: false,
            autologin: false,
            ext_proxy1: nil,
            ext_proxy2: nil,
            webrtc: true

  @type t :: %__MODULE__{
          aor: String.t(),
          autopaused: boolean(),
          autologin: boolean(),
          ext_proxy1: String.t() | nil,
          ext_proxy2: String.t() | nil,
          webrtc: boolean()
        }

  # The shape a proxy slug must have — the same reading the queue slugs use.
  @slug ~r/^[a-z0-9][a-z0-9._-]*$/

  @doc """
  Parse `user@domain` as kelictl (a string) and the API (JSON) give it.
  Downcased. `fields` may carry `"autologin"` (a boolean, or `"true"` /
  `"false"` from kelictl) to set the agent's login mode; absent leaves the
  default, login by SUBSCRIBE. It may also carry `"ext_proxy1"` /
  `"ext_proxy2"` (slugs of `sip-proxy` servers of the queue's domain) to
  declare an external agent; an empty string clears the field. And `"webrtc"`
  (a boolean, or `"true"` / `"false"`) to declare an agent whose device never
  does WebRTC; absent leaves the default, `true`.
  """
  @spec parse(term(), map()) :: {:ok, t()} | {:error, String.t()}
  def parse(value, fields \\ %{}) when is_map(fields) do
    with {:ok, %__MODULE__{} = member} <- parse_aor(value),
         {:ok, member} <- parse_bool(member, fields, "autologin"),
         {:ok, member} <- parse_bool(member, fields, "webrtc"),
         {:ok, member} <- parse_proxy(member, fields, "ext_proxy1"),
         {:ok, member} <- parse_proxy(member, fields, "ext_proxy2") do
      {:ok, member}
    end
  end

  # A boolean field: absent leaves the field as it was, `true` / `false` (or
  # the strings kelictl gives) set it, anything else is refused.
  defp parse_bool(member, fields, key) do
    case Map.fetch(fields, key) do
      :error ->
        {:ok, member}

      {:ok, v} when is_boolean(v) ->
        {:ok, Map.put(member, String.to_existing_atom(key), v)}

      {:ok, "true"} ->
        {:ok, Map.put(member, String.to_existing_atom(key), true)}

      {:ok, "false"} ->
        {:ok, Map.put(member, String.to_existing_atom(key), false)}

      {:ok, v} ->
        {:error, "#{key} must be true or false, got #{inspect(v)}"}
    end
  end

  # A proxy slug: absent leaves the field as it was, an empty value clears it.
  defp parse_proxy(member, fields, key) do
    case Map.fetch(fields, key) do
      :error ->
        {:ok, member}

      {:ok, v} when v in [nil, ""] ->
        {:ok, Map.put(member, String.to_existing_atom(key), nil)}

      {:ok, v} when is_binary(v) ->
        v = v |> String.trim() |> String.downcase()

        if v =~ @slug do
          {:ok, Map.put(member, String.to_existing_atom(key), v)}
        else
          {:error, "#{key} must be a slug (lowercase letters, digits, . _ -), got #{inspect(v)}"}
        end

      {:ok, v} ->
        {:error, "#{key} must be a string, got #{inspect(v)}"}
    end
  end

  defp parse_aor(value) when is_binary(value) do
    value = String.trim(value)
    normalized = Agents.normalize(value)

    with {user, host} <- Agents.split_aor(normalized),
         true <- user != "" and is_binary(host) and host != "",
         # One canonical, idempotent form for declarations, persistence and lookups;
         # input that does not normalize to a full AOR is rejected above.
         true <- Agents.normalize(normalized) == normalized do
      {:ok, %__MODULE__{aor: normalized}}
    else
      _ -> {:error, "aor must be user@domain, got #{inspect(value)}"}
    end
  end

  defp parse_aor(other), do: {:error, "aor must be user@domain, got #{inspect(other)}"}

  @doc "The member's own domain, read off its AOR."
  @spec domain(t()) :: String.t()
  def domain(%__MODULE__{aor: aor}) do
    case Agents.split_aor(aor) do
      {_user, domain} when is_binary(domain) -> domain
      _no_domain -> aor
    end
  end

  @doc "Whether the member is an external agent, behind a third-party proxy."
  @spec external?(t()) :: boolean()
  def external?(%__MODULE__{ext_proxy1: slug}), do: is_binary(slug) and slug != ""

  @doc """
  The members with `aor`'s `autopaused` flag set to `flag` — the queue's own
  pause flag, flipped wherever the service sets it (an agent who let a call
  ring out) or lifts it (the agent's own publication, `member unpause`).
  """
  @spec set_autopaused([t()], String.t(), boolean()) :: [t()]
  def set_autopaused(members, aor, flag) do
    Enum.map(members, fn
      %__MODULE__{aor: ^aor} = m -> %{m | autopaused: flag}
      m -> m
    end)
  end

  @doc """
  Apply the editable fields of `fields` to an existing member — what
  `queue member update` changes: `autologin`, `webrtc`, `ext_proxy1`,
  `ext_proxy2`. A key absent keeps the current value, an empty `ext_proxy`
  clears it (the same reading as `parse/2`). The AOR and the `autopaused` flag
  never change.
  """
  @spec update(t(), map()) :: {:ok, t()} | {:error, String.t()}
  def update(%__MODULE__{} = member, fields) when is_map(fields) do
    with {:ok, member} <- parse_bool(member, fields, "autologin"),
         {:ok, member} <- parse_bool(member, fields, "webrtc"),
         {:ok, member} <- parse_proxy(member, fields, "ext_proxy1"),
         {:ok, member} <- parse_proxy(member, fields, "ext_proxy2") do
      {:ok, member}
    end
  end
end

defmodule Kelix.Mod.Queue.Definition do
  @moduledoc """
  One call queue: its definition and its members — never a runtime state (no
  login, no waiting call, no counter, no wrap-up timer), design
  `docs/design/DESIGN-ACD.md` §4.

  `build/2` is the single reading of what an operator typed, from kelictl
  (every value a string) or from the API (JSON values), for a creation as for a
  partial update — so the two frontals, and the state file, cannot disagree on
  what a field means.
  """

  alias Kelix.Mod.Queue.{Member, Policy}

  @fields ~w(domain slug strategy ring_timeout wrapup max_wait join_empty retry autopause announce)

  @type t :: %__MODULE__{}

  defstruct domain: nil,
            slug: nil,
            strategy: "longest_idle",
            ring_timeout: 15,
            wrapup: 0,
            max_wait: 0,
            join_empty: false,
            retry: 5,
            autopause: false,
            announce: 0,
            members: []

  @doc "The argument names `build/2` reads, for the control declarations."
  def fields(), do: @fields

  @doc "The distribution policies — the names the registered modules declare."
  def strategies(), do: Policy.names()

  @doc """
  A queue from `args` laid over `base` (a creation starts from the defaults, an
  update from the queue as it stands). `{:ok, queue}` or `{:error, message}`.
  """
  @spec build(map(), t()) :: {:ok, t()} | {:error, String.t()}
  def build(args, %__MODULE__{} = base \\ %__MODULE__{}) when is_map(args) do
    with {:ok, q} <- put_string(base, args, "domain", &String.downcase/1),
         {:ok, q} <- put_string(q, args, "slug", &String.downcase/1),
         {:ok, q} <- put_enum(q, args, "strategy", Policy.names()),
         {:ok, q} <- put_non_neg_int(q, args, "ring_timeout"),
         {:ok, q} <- put_non_neg_int(q, args, "wrapup"),
         {:ok, q} <- put_non_neg_int(q, args, "max_wait"),
         {:ok, q} <- put_bool(q, args, "join_empty"),
         {:ok, q} <- put_pos_int(q, args, "retry"),
         {:ok, q} <- put_bool(q, args, "autopause"),
         {:ok, q} <- put_non_neg_int(q, args, "announce"),
         :ok <- check_required(q),
         :ok <- check_slug(q.slug) do
      {:ok, q}
    end
  end

  @doc "What `show` and `list` display: the whole definition, members as rows."
  @spec public(t()) :: map()
  def public(%__MODULE__{} = q) do
    q
    |> Map.from_struct()
    |> Map.update(:members, [], fn members ->
      for %Member{} = m <- members,
          do: %{
            aor: m.aor,
            autopaused: m.autopaused,
            autologin: m.autologin,
            ext_proxy1: m.ext_proxy1,
            ext_proxy2: m.ext_proxy2,
            webrtc: m.webrtc
          }
    end)
  end

  # ── fields ──────────────────────────────────────────────────────────────────

  # A key absent leaves the field as it was.
  defp fetch(args, key) do
    case Map.fetch(args, key) do
      {:ok, value} -> {:ok, value}
      :error -> :absent
    end
  end

  defp put_string(q, args, key, norm) do
    case fetch(args, key) do
      :absent -> {:ok, q}
      {:ok, v} when v in [nil, ""] -> {:ok, Map.put(q, field(key), nil)}
      {:ok, v} when is_binary(v) -> {:ok, Map.put(q, field(key), norm.(String.trim(v)))}
      {:ok, v} -> {:error, "#{key} must be a string, got #{inspect(v)}"}
      error -> error
    end
  end

  defp put_enum(q, args, key, values) do
    case fetch(args, key) do
      :absent ->
        {:ok, q}

      {:ok, v} when is_binary(v) ->
        v = String.trim(v)

        if v in values do
          {:ok, Map.put(q, field(key), v)}
        else
          {:error, "#{key} must be one of #{Enum.join(values, " | ")}, got #{inspect(v)}"}
        end

      {:ok, v} ->
        {:error, "#{key} must be a string, got #{inspect(v)}"}

      error ->
        error
    end
  end

  defp put_bool(q, args, key) do
    case fetch(args, key) do
      :absent -> {:ok, q}
      {:ok, v} when is_boolean(v) -> {:ok, Map.put(q, field(key), v)}
      {:ok, "true"} -> {:ok, Map.put(q, field(key), true)}
      {:ok, "false"} -> {:ok, Map.put(q, field(key), false)}
      {:ok, v} -> {:error, "#{key} must be true or false, got #{inspect(v)}"}
      error -> error
    end
  end

  defp put_pos_int(q, args, key), do: put_int(q, args, key, &(&1 > 0), "a positive integer")

  defp put_non_neg_int(q, args, key),
    do: put_int(q, args, key, &(&1 >= 0), "a non-negative integer")

  defp put_int(q, args, key, accept, what) do
    case fetch(args, key) do
      :absent ->
        {:ok, q}

      {:ok, v} when is_integer(v) ->
        if accept.(v),
          do: {:ok, Map.put(q, field(key), v)},
          else: {:error, "#{key} must be #{what}, got #{inspect(v)}"}

      {:ok, v} when is_binary(v) ->
        case Integer.parse(String.trim(v)) do
          {n, ""} ->
            if accept.(n),
              do: {:ok, Map.put(q, field(key), n)},
              else: {:error, "#{key} must be #{what}, got #{inspect(v)}"}

          _ ->
            {:error, "#{key} must be #{what}, got #{inspect(v)}"}
        end

      {:ok, v} ->
        {:error, "#{key} must be #{what}, got #{inspect(v)}"}

      error ->
        error
    end
  end

  defp field(key), do: String.to_existing_atom(key)

  defp check_required(q) do
    cond do
      is_nil(q.domain) or q.domain == "" -> {:error, "domain is required"}
      is_nil(q.slug) or q.slug == "" -> {:error, "slug is required"}
      true -> :ok
    end
  end

  defp check_slug(slug) do
    if slug =~ ~r/^[a-z0-9][a-z0-9._-]*$/ do
      :ok
    else
      {:error, "slug must be a lowercase name (letters, digits, . _ -), got #{inspect(slug)}"}
    end
  end
end
