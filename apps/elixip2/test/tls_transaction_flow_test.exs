defmodule SIP.Test.TLSFlowTransport do
  @moduledoc false
  use GenServer

  def transport_str, do: "tls"
  def is_reliable, do: true

  # Test seam: kill the cached owner while the selector is computing its
  # registry key, after the first liveness check has already succeeded.
  def select_instance(%SIP.Uri{tp_pid: pid}) when is_pid(pid) do
    if Application.get_env(:elixip2, :tls_flow_test_kill_on_select, false) do
      GenServer.stop(pid)
    end

    nil
  end

  def select_instance(_uri), do: nil

  @impl true
  def init(arg), do: {:ok, %{arg: arg, count: 0}}

  @impl true
  def handle_call(:getlocalipandport, _from, state) do
    {:reply, {:ok, {127, 0, 0, 1}, 5060}, state}
  end

  def handle_call({:sendmsg, message, destip, destport}, _from, state) do
    if pid = Application.get_env(:elixip2, :tls_flow_test_listener) do
      send(pid, {:tls_flow_send, self(), message, destip, destport})
    end

    {:reply, :ok, %{state | count: state.count + 1}}
  end
end

defmodule SIP.Test.TLSTransactionFlowTest do
  @moduledoc """
  The transaction layer must revalidate a cached TLS flow, not just the
  selector when called directly.
  """
  use ExUnit.Case, async: false

  alias SIP.Test.TLSFlowTransport

  setup_all do
    :ok = SIP.Transac.start()
    :ok = SIP.Transport.Selector.start()
    :ok
  end

  setup do
    SIP.Test.AppEnv.preserve([
      :tls_verify,
      :tls_cacertfile,
      :tls_flow_test_listener,
      :tls_flow_test_kill_on_select
    ])

    SIP.Test.AppEnv.preserve_proxy()
    Application.put_env(:elixip2, :tls_verify, true)
    Application.delete_env(:elixip2, :tls_cacertfile)
    Application.delete_env(:elixip2, :tls_flow_test_kill_on_select)
    Application.delete_env(:elixip2, :proxyuri)
    Application.delete_env(:elixip2, :proxyusesrv)
    Application.put_env(:elixip2, :tls_flow_test_listener, self())
    :ok
  end

  defp request(ruri, callid) do
    %{
      "Max-Forwards" => "70",
      method: :MESSAGE,
      ruri: ruri,
      from: %SIP.Uri{scheme: "sip:", userpart: "alice", domain: "caller.example"},
      to: %SIP.Uri{scheme: "sip:", userpart: "bob", domain: "flow.example"},
      useragent: "Elixipp-test",
      callid: callid,
      cseq: [1, :MESSAGE],
      contentlength: 0
    }
  end

  defp dialog_state(ruri) do
    %SIP.DialogImpl{
      msg: request(ruri, "dialog-original"),
      allows: [:MESSAGE],
      direction: :outbound,
      state: :confirmed,
      cseq: 1,
      callid: "dialog-flow",
      fromtag: "local-tag",
      totag: "remote-tag",
      transactions: %{}
    }
  end

  defp in_dialog_request do
    request(
      %SIP.Uri{scheme: "sip:", userpart: "bob", domain: "new-recipient.example"},
      "dialog-next"
    )
  end

  test "a policy change refuses a cached flow before the real transaction sends" do
    ruri = %SIP.Uri{
      scheme: "sip:",
      userpart: "bob",
      domain: "flow.example",
      proto: "TLS",
      destip: {127, 0, 0, 1},
      destport: 46_100,
      destproto: "TLS",
      tp_module: TLSFlowTransport
    }

    assert {:ok, transaction, sent} =
             SIP.Transac.start_uac_transaction(request(ruri, "tls-flow-one"), 5)

    assert_receive {:tls_flow_send, transport_pid, _message, _ip, _port}, 1_000
    assert transport_pid == sent.ruri.tp_pid

    on_exit(fn ->
      if Process.alive?(transport_pid), do: GenServer.stop(transport_pid)
    end)

    # Leave no retransmission timer that could be mistaken for the second send.
    GenServer.stop(transaction)
    sent_before = :sys.get_state(transport_pid).count

    Application.put_env(:elixip2, :tls_verify, false)

    assert SIP.Transac.start_uac_transaction(request(sent.ruri, "tls-flow-two"), 5) ==
             :no_transport_available

    assert :sys.get_state(transport_pid).count == sent_before
  end

  test "an in-dialog request retains TLS routing and revalidates it before sending" do
    selected =
      SIP.Transport.Selector.select_transport(%SIP.Uri{
        scheme: "sip:",
        userpart: "bob",
        domain: "dialog-flow.example",
        proto: "TLS",
        destip: {127, 0, 0, 1},
        destport: 46_101,
        destproto: "TLS",
        tp_module: TLSFlowTransport
      })

    assert %SIP.Uri{tp_pid: transport_pid} = selected

    on_exit(fn ->
      if Process.alive?(transport_pid), do: GenServer.stop(transport_pid)
    end)

    state = dialog_state(selected)

    assert {{:ok, transaction}, newstate} =
             SIP.DialogImpl.send_in_dialog_request(state, in_dialog_request())

    assert_receive {:tls_flow_send, ^transport_pid, _message, _ip, _port}, 1_000
    assert %{req: %{ruri: copied}} = Map.fetch!(newstate.transactions, transaction)
    assert copied.destproto == "TLS"
    assert copied.tls_identity == {:dns, "dialog-flow.example"}
    assert copied.tls_identity_source == :direct

    GenServer.stop(transaction)
    sent_before = :sys.get_state(transport_pid).count
    Application.put_env(:elixip2, :tls_verify, false)

    assert {:no_transport_available, _state} =
             SIP.DialogImpl.send_in_dialog_request(state, in_dialog_request())

    assert :sys.get_state(transport_pid).count == sent_before
  end

  test "a per-peer proxy never reuses a direct flow with the same identity" do
    base = %SIP.Uri{
      scheme: "sip:",
      userpart: "bob",
      domain: "peer-proxy.example",
      proto: "TLS",
      destip: {127, 0, 0, 1},
      destport: 46_103,
      destproto: "TLS",
      tp_module: TLSFlowTransport
    }

    assert %SIP.Uri{tp_pid: direct_pid} = direct = SIP.Transport.Selector.select_transport(base)

    on_exit(fn ->
      if Process.alive?(direct_pid), do: GenServer.stop(direct_pid)
    end)

    assert %SIP.Uri{tp_pid: peer_pid} =
             peer =
             SIP.Session.B2bua.resolve_outbound_proxy(base)

    on_exit(fn ->
      if Process.alive?(peer_pid), do: GenServer.stop(peer_pid)
    end)

    assert direct.tls_identity_source == :direct
    assert peer.tls_identity_source == :peer_proxy
    assert peer.tls_identity == direct.tls_identity
    refute peer_pid == direct_pid

    assert SIP.Transport.Selector.reselect_transport(%{
             direct
             | tls_identity_source: :peer_proxy
           }) == :invalidtransport
  end

  test "a reliable PID dying during transaction reselection is refused without replacement" do
    target = %SIP.Uri{
      scheme: "sip:",
      userpart: "bob",
      domain: "death-during-reselect.example",
      proto: "TLS",
      destip: {127, 0, 0, 1},
      destport: 46_104,
      destproto: "TLS",
      tp_module: TLSFlowTransport
    }

    assert %SIP.Uri{tp_pid: pid} = selected = SIP.Transport.Selector.select_transport(target)
    assert [registry_key] = Registry.keys(Registry.SIPTransport, pid)
    ref = Process.monitor(pid)

    on_exit(fn ->
      if Process.alive?(pid), do: GenServer.stop(pid)
    end)

    Application.put_env(:elixip2, :tls_flow_test_kill_on_select, true)

    assert SIP.Transac.start_uac_transaction(request(selected, "death-during-reselect"), 5) ==
             :no_transport_available

    assert_receive {:DOWN, ^ref, :process, ^pid, _reason}, 1_000

    assert SIP.Test.Wait.until(fn ->
             Registry.lookup(Registry.SIPTransport, registry_key) == []
           end)

    refute_receive {:tls_flow_send, _pid, _message, _ip, _port}, 200
  end

  test "a dead WSS flow with a DNS destination is not reopened" do
    dead = spawn(fn -> :ok end)
    ref = Process.monitor(dead)
    assert_receive {:DOWN, ^ref, :process, ^dead, _reason}, 1_000

    ruri = %SIP.Uri{
      scheme: "sip:",
      userpart: "bob",
      domain: "dead-wss.example",
      proto: "WSS",
      destip: "localhost",
      destport: 46_102,
      destproto: "WSS",
      tp_module: TLSFlowTransport,
      tp_pid: dead,
      tls_identity: {:dns, "localhost"},
      tls_identity_source: :direct
    }

    assert SIP.Transac.start_uac_transaction(request(ruri, "dead-wss"), 5) ==
             :no_transport_available

    refute_receive {:tls_flow_send, _pid, _message, _ip, _port}, 200
  end
end
