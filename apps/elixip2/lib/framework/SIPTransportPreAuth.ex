defmodule SIP.Transport.PreAuth do
  @moduledoc """
  Absolute deadline for an inbound connection that has not authenticated yet.

  The deadline starts when the connection is accepted and is NOT re-armed by
  traffic. Only a successful authentication verdict cancels it. This keeps a
  peer from holding a listener slot indefinitely with partial requests, keepalive
  frames or other unauthenticated traffic.

  Listeners pass `:preauth_timeout` in milliseconds. The application environment
  keys are `:tcp_preauth_timeout`, `:tls_preauth_timeout` and
  `:wss_preauth_timeout`. `0` and `:infinity` explicitly disable the deadline for
  deployments that intentionally accept unauthenticated trunks.
  """

  @default_timeout 60_000

  def default_timeout, do: @default_timeout

  @doc "Read and validate the per-listener `:preauth_timeout` option."
  def configured(env_key, opts) do
    opts
    |> Keyword.get(:preauth_timeout, Application.get_env(:elixip2, env_key, @default_timeout))
    |> validate!()
  end

  @doc "Start the deadline for an inbound transport state."
  def start(state, env_key) do
    timeout =
      state
      |> Map.get(:preauth_timeout, Application.get_env(:elixip2, env_key, @default_timeout))
      |> validate!()

    case timeout do
      disabled when disabled in [0, :infinity] ->
        state
        |> Map.put(:preauth_timer, nil)
        |> Map.delete(:preauth_deadline)

      milliseconds when is_integer(milliseconds) and milliseconds > 0 ->
        token = make_ref()
        deadline = System.monotonic_time(:millisecond) + milliseconds
        timer = Process.send_after(self(), {:preauth_timeout, token}, milliseconds)

        state
        |> Map.put(:preauth_timer, {token, timer})
        |> Map.put(:preauth_deadline, deadline)
    end
  end

  @doc "Cancel the deadline after a successful authentication verdict before it expires."
  def authenticated(state) do
    case Map.get(state, :preauth_timer) do
      {_token, timer} ->
        # A digest completed after the absolute deadline must not erase a timeout
        # already due in the mailbox. Likewise, cancel_timer/1 answering false means
        # that the timer fired first; leave the token armed so that message closes us.
        if expired?(state) do
          state
        else
          case Process.cancel_timer(timer) do
            false ->
              state

            _cancelled ->
              state
              |> Map.put(:preauth_timer, nil)
              |> Map.delete(:preauth_deadline)
          end
        end

      nil ->
        state
    end
  end

  defp expired?(%{preauth_deadline: deadline}) when is_integer(deadline) do
    System.monotonic_time(:millisecond) >= deadline
  end

  defp expired?(_state), do: false

  @doc "Whether a timeout message belongs to the current, uncancelled deadline."
  def timeout?(state, {:preauth_timeout, token}) do
    match?({^token, _timer}, Map.get(state, :preauth_timer))
  end

  def timeout?(_state, _message), do: false

  @doc "Ensure a blocked handshake cannot outlive a finite pre-auth deadline."
  def validate_deadlines!(handshake_timeout, preauth_timeout)
      when is_integer(preauth_timeout) and preauth_timeout > 0 and
             handshake_timeout > preauth_timeout do
    raise ArgumentError,
          "handshake_timeout (#{handshake_timeout}) must not exceed preauth_timeout " <>
            "(#{preauth_timeout})"
  end

  def validate_deadlines!(_handshake_timeout, _preauth_timeout), do: :ok

  @doc "Validate a timeout in milliseconds, or the explicit disable values."
  def validate!(timeout) when is_integer(timeout) and timeout >= 0, do: timeout
  def validate!(:infinity), do: :infinity

  def validate!(other) do
    raise ArgumentError,
          "preauth_timeout must be a non-negative integer or :infinity, got: #{inspect(other)}"
  end
end
