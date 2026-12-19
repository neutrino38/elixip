defmodule Kelix.Mod.Queuemetrics.Sink.HttpPush do
  @moduledoc """
  The reference `Kelix.Mod.Queuemetrics.Sink`: push each `queue_log` line
  directly over HTTP to QueueMetrics' `jsonQLoaderApi.do` — the webservice the
  Loway Uniloader uses, which the Loway documentation says can be
  reimplemented as-is. **No Uniloader, no intermediate base, no shared file**
  (the constraint posed by the design): the HTTP client is implemented here,
  on `:httpc`, the same client the MCU module uses.

  ## The default contract — pending Q0

  Point ouvert 1 of the design (bloquant) is the exact contract of the
  deployed version: URL, auth, accepted line format, realtime latency. What is
  implemented here is the Uniloader-style contract the design documents, and
  every choice of it sits in this module so the Q0 answer changes nothing
  else:

    * `POST {url}/jsonQLoaderApi.do` — `url` is the `[module.queuemetrics]`
      base, e.g. `https://qm.example.com/queuemetrics`;
    * authentication: HTTP basic `user` / `password` (the "robot" user), and
      the `token` (the partition) as a query parameter — never logged, same
      discipline as the `auth_ha1`;
    * body: the line plus `\\n`, `text/plain` — one line per request, so the
      order the outbox guarantees is the order QueueMetrics sees, each send
      waiting for the previous one's answer;
    * accepted: any 2xx. Anything else is `{:error, …}` and the exporter
      retries the same line (at-least-once; QueueMetrics dedups on its own
      high-water mark).

  ## Tests

  `:transport` replaces the HTTP layer — a `(url, headers, body ->
  {:ok, status} | {:error, reason})` function — which is what lets the tests
  assert the exact request (URL, basic auth, token, body) and the ordering
  with no QueueMetrics in sight.
  """

  @behaviour Kelix.Mod.Queuemetrics.Sink

  @loader_path "/jsonQLoaderApi.do"
  @httpc_profile :kelix_queuemetrics
  @default_timeout_ms 10_000

  @impl Kelix.Mod.Queuemetrics.Sink
  def init(config) do
    with {:ok, url} <- fetch_url(config),
         {:ok, user} <- fetch_credential(config, "user"),
         {:ok, password} <- fetch_credential(config, "password") do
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

  @impl Kelix.Mod.Queuemetrics.Sink
  def push(line, state) do
    url = state.url <> @loader_path <> token_query(state.token)
    headers = [{~c"authorization", basic_auth(state.user, state.password)}]
    body = line <> "\n"

    case do_request(state.transport, url, headers, body, state.timeout_ms) do
      {:ok, status} when status in 200..299 ->
        {:ok, state}

      {:ok, status} ->
        {:error, {:http_error, status}, state}

      {:error, reason} ->
        {:error, reason, state}
    end
  end

  # ── the request ─────────────────────────────────────────────────────────────

  # The injected transport of the tests, or :httpc.
  defp do_request(nil, url, headers, body, timeout_ms) do
    http_opts = [timeout: timeout_ms, connect_timeout: timeout_ms]

    case :httpc.request(
           :post,
           {String.to_charlist(url), headers, ~c"text/plain", body},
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

  # ── config ──────────────────────────────────────────────────────────────────

  defp fetch_url(config) do
    case Map.get(config, "url") do
      url when is_binary(url) and url != "" -> {:ok, url}
      _ -> {:error, "[module.queuemetrics]: missing required `url`"}
    end
  end

  defp fetch_credential(config, key) do
    case Map.get(config, key) do
      value when is_binary(value) and value != "" -> {:ok, value}
      _ -> {:error, "[module.queuemetrics]: missing required `#{key}`"}
    end
  end

  # The partition token rides the query string, as the Uniloader contract
  # documents it.
  defp token_query(nil), do: ""
  defp token_query(""), do: ""
  defp token_query(token), do: "?token=#{URI.encode_www_form(token)}"

  # Never logged: the header is built here and goes straight to the wire.
  defp basic_auth(user, password) do
    String.to_charlist("Basic " <> Base.encode64("#{user}:#{password}"))
  end

  # A profile of our own rather than httpc's default one, as the MCU module
  # does: the family option is per profile and would otherwise be a node-wide
  # change made from inside a loadable module.
  defp ensure_profile do
    :inets.start(:httpc, [{:profile, @httpc_profile}])
    :httpc.set_options([max_sessions: 20, ipfamily: :inet6fb4], @httpc_profile)
    :ok
  end
end
