defmodule SIP.Test.SecuritySink do
  @moduledoc """
  Install `Elixip.Security`'s sink for one test: every incident the stack
  reports arrives in the test process's own mailbox as `{:incident, incident}`.

  The destination travels in one `:persistent_term` slot rather than a
  registered name: a test process can already carry a registered name of its
  own, and a process has only one. Only for `async: false` test modules — the
  slot is global, and two concurrent installs would steal each other's
  incidents. The previous sink, if any, is restored in `on_exit/1`.
  """

  alias Elixip.Security.Incident
  import ExUnit.Callbacks, only: [on_exit: 1]

  @slot __MODULE__

  @doc "The sink itself: forward to whichever test process installed it."
  @spec take(Incident.t()) :: :ok
  def take(%Incident{} = incident) do
    case :persistent_term.get(@slot, nil) do
      pid when is_pid(pid) -> send(pid, {:incident, incident})
      _other -> :ok
    end

    :ok
  end

  @doc "Install the sink for the calling test process."
  @spec install() :: :ok
  def install do
    prev = Application.get_env(:elixip2, :security_sink)
    :persistent_term.put(@slot, self())
    Application.put_env(:elixip2, :security_sink, {__MODULE__, :take})

    on_exit(fn ->
      if prev,
        do: Application.put_env(:elixip2, :security_sink, prev),
        else: Application.delete_env(:elixip2, :security_sink)

      :persistent_term.erase(@slot)
    end)

    :ok
  end
end
