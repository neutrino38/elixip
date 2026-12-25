defmodule SIP.Test.SecuritySink do
  @moduledoc """
  Install `Elixip.Security`'s sink for one test: every incident the stack
  reports arrives in the test process's own mailbox as `{:incident, incident}`.

  Only for `async: false` test modules: the sink is global application
  environment, so two concurrent installs would steal each other's incidents.
  The previous sink, if any, is restored in `on_exit/1`.
  """

  alias Elixip.Security.Incident
  import ExUnit.Callbacks, only: [on_exit: 1]

  @doc "The registered name the sink sends to, and the sink itself."
  def take(%Incident{} = incident), do: send(__MODULE__, {:incident, incident})

  @doc "Install the sink for the calling test process."
  def install do
    prev = Application.get_env(:elixip2, :security_sink)
    Process.register(self(), __MODULE__)
    Application.put_env(:elixip2, :security_sink, {__MODULE__, :take})

    on_exit(fn ->
      if prev,
        do: Application.put_env(:elixip2, :security_sink, prev),
        else: Application.delete_env(:elixip2, :security_sink)

      try do
        Process.unregister(__MODULE__)
      catch
        :error, _ -> :ok
      end
    end)

    :ok
  end
end
