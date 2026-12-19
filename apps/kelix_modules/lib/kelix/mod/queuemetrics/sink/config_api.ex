defmodule Kelix.Mod.Queuemetrics.Sink.ConfigApi do
  @moduledoc """
  The configuration-mirror transport of lot Q4: push the mirror configuration
  (queues, agents) to QueueMetrics' `jsonEditorApi.do` — the JSON config API
  the Loway documentation documents for reading/creating/modifying agents,
  queues and DNIS, completed by the JSON config synchroniser
  (`QmPushCfgService`).

  **Default contract, pending Q0** — like `Sink.HttpPush`, every choice sits
  in this module so the answer of point ouvert 1 (bloquant) changes nothing
  else:

    * `POST {url}/jsonEditorApi.do`, HTTP basic `user` / `password`, the
      `token` (partition) as a query parameter — credentials never logged;
    * body: one JSON entity, `content-type: application/json`:
      `%{"entity" => "queue" | "agent", "action" => "set", "name" => …}` —
      an agent carries `"queues" => [queue names]`;
    * accepted: any 2xx.

  `:transport` replaces the HTTP layer in tests — a
  `(url, headers, body -> {:ok, status} | {:error, reason})` function.
  """

  @editor_path "/jsonEditorApi.do"
  @httpc_profile :kelix_queuemetrics_config
  @default_timeout_ms 10_000

  @doc "Validate the config and return the API state."
  @spec init(map()) :: {:ok, map()} | {:error, term()}
  def init(config) do
    with {:ok, url} <- fetch(config, "url"),
         {:ok, user} <- fetch(config, "user"),
         {:ok, password} <- fetch(config, "password") do
      ensure_profile()

      {:ok,
       %{
         url: String.trim_trailing(url, "/"),
         user: user,
         password: password,
         token: Map.get(config, "token"),
         timeout_ms: Map.get(config, "timeout_ms", @default_timeout_ms),
         transport: Map.get(config, :transport)
       }}
    end
  end

  @doc """
  Push one entity — `%{"entity" => "queue" | "agent", "action" => "set",
  "name" => …}` plus `"queues"` for an agent. `:ok` when accepted.
  """
  @spec push_entity(map(), map()) :: :ok | {:error, term()}
  def push_entity(state, entity) do
    url = state.url <> @editor_path <> token_query(state.token)
    headers = [{~c"authorization", basic_auth(state.user, state.password)}]
    body = Jason.encode!(entity)

    case do_request(state.transport, url, headers, body, state.timeout_ms) do
      {:ok, status} when status in 200..299 -> :ok
      {:ok, status} -> {:error, {:http_error, status}}
      {:error, reason} -> {:error, reason}
    end
  end

  defp do_request(nil, url, headers, body, timeout_ms) do
    http_opts = [timeout: timeout_ms, connect_timeout: timeout_ms]

    case :httpc.request(
           :post,
           {String.to_charlist(url), headers, ~c"application/json", body},
           http_opts,
           [body_format: :binary],
           @httpc_profile
         ) do
      {:ok, {{_http_version, status, _reason}, _headers, _body}} -> {:ok, status}
      {:error, reason} -> {:error, reason}
    end
  end

  defp do_request(transport, url, headers, body, _timeout_ms) when is_function(transport, 3),
    do: transport.(url, headers, body)

  defp fetch(config, key) do
    case Map.get(config, key) do
      v when is_binary(v) and v != "" -> {:ok, v}
      _ -> {:error, "[module.queuemetrics]: missing required `#{key}`"}
    end
  end

  defp token_query(nil), do: ""
  defp token_query(""), do: ""
  defp token_query(token), do: "?token=#{URI.encode_www_form(token)}"

  defp basic_auth(user, password) do
    String.to_charlist("Basic " <> Base.encode64("#{user}:#{password}"))
  end

  defp ensure_profile do
    :inets.start(:httpc, [{:profile, @httpc_profile}])
    :httpc.set_options([max_sessions: 10, ipfamily: :inet6fb4], @httpc_profile)
    :ok
  end
end
