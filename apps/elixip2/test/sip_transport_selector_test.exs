defmodule SIP.Test.TransportSelector do
  @moduledoc """
  `SIP.Transport.Selector.select_transport/1` — the three levels of selection
  (kelixip design §6.4, decision §16.6):

    1. a live `tp_pid` → send over that flow, no DNS and no registry lookup;
    2. `destip` + `destport` already known → skip DNS, find/launch the transport;
    3. otherwise → resolve the R-URI (the historical path, covered by the rest of
       the suite).

  The assertions deliberately avoid depending on shared state: whether an
  unresolvable host yields `:invalidsipdestination` or `:invalidtransport`, and
  whether port 5060 is free, both depend on what the other test files did. So a
  fall-through is asserted as **"the flow was not used"**, and the transports
  launched here are local fakes with instance names that cannot collide with the
  real ones in `Registry.SIPTransport`.
  """
  use ExUnit.Case, async: false

  alias SIP.Transport.Selector

  # Stands in for an inbound connected transport (a browser's WSS spawned by the
  # listener): a live process that is NOT in Registry.SIPTransport.
  defmodule FakeFlow do
    use GenServer
    def transport_str, do: "wss"
    def is_reliable, do: true
    @impl true
    def init(_), do: {:ok, nil}
  end

  # A launchable fake: reliable, so its registry instance name carries the peer,
  # "UDP_<ip>:<port>" — never a name the node's real sockets use. It binds
  # nothing, so level 2 can be tested without touching a port.
  defmodule FakeDest do
    use GenServer
    def transport_str, do: "udp"
    def is_reliable, do: true
    @impl true
    def init(_), do: {:ok, nil}
  end

  # A reliable TLS fake: its init argument is retained as state so tests can see
  # the exact typed identity the selector passed to the transport.
  defmodule FakeTLS do
    use GenServer
    def transport_str, do: "tls"
    def is_reliable, do: true
    @impl true
    def init(arg), do: {:ok, arg}
  end

  # An unreliable launchable fake, under a protocol name of its own so its
  # instances cannot collide with the node's real UDP sockets.
  defmodule FakeDatagram do
    use GenServer
    def transport_str, do: "udpfake"
    def is_reliable, do: false
    @impl true
    def init(_), do: {:ok, nil}
  end

  setup_all do
    :ok = Selector.start()
    :ok
  end

  setup do
    SIP.Test.AppEnv.preserve([:tls_verify, :tls_cacertfile])
    SIP.Test.AppEnv.preserve_proxy()
    Application.put_env(:elixip2, :tls_verify, true)
    Application.delete_env(:elixip2, :tls_cacertfile)
    Application.delete_env(:elixip2, :proxyuri)
    Application.delete_env(:elixip2, :proxyusesrv)
    :ok
  end

  defp flow() do
    {:ok, pid} = GenServer.start_link(FakeFlow, nil)
    pid
  end

  defp dead_flow() do
    {:ok, pid} = GenServer.start(FakeFlow, nil)
    ref = Process.monitor(pid)
    GenServer.stop(pid)
    receive do: ({:DOWN, ^ref, :process, ^pid, _} -> :ok)
    pid
  end

  defp uri(fields) do
    struct(%SIP.Uri{userpart: "bob", domain: "nowhere.invalid", scheme: "sip:"}, fields)
  end

  # level 1 did not fire: whatever the selector returned, it is not that flow
  defp refute_flow_used(result, pid) do
    case result do
      %SIP.Uri{tp_pid: ^pid} -> flunk("the selector sent over the flow #{inspect(pid)}")
      _ -> :ok
    end
  end

  describe "level 1 — send over an existing flow" do
    test "a live tp_pid is used as-is, without resolving anything" do
      pid = flow()

      assert %SIP.Uri{tp_pid: ^pid, tp_module: FakeFlow, destproto: "WSS"} =
               Selector.select_transport(uri(tp_pid: pid, tp_module: FakeFlow))
    end

    test "an already resolved flow keeps its destination untouched" do
      pid = flow()

      selected =
        Selector.select_transport(
          uri(tp_pid: pid, tp_module: FakeFlow, destip: {10, 0, 0, 9}, destport: 41_234)
        )

      assert selected.destip == {10, 0, 0, 9}
      assert selected.destport == 41_234
      assert selected.tp_pid == pid
    end

    test "the module is derived from destproto when only that is known" do
      pid = flow()
      selected = Selector.select_transport(uri(tp_pid: pid, destproto: "WSS"))
      assert selected.tp_module == SIP.Transport.WSS
      assert selected.tp_pid == pid
    end

    test "a dead flow is not used (its binding is purged anyway)" do
      pid = dead_flow()

      Selector.select_transport(uri(tp_pid: pid, tp_module: FakeFlow))
      |> refute_flow_used(pid)
    end

    test "the transport is never guessed: no module and no destproto ⇒ not used" do
      pid = flow()

      Selector.select_transport(uri(tp_pid: pid))
      |> refute_flow_used(pid)
    end

    test "the unittest marker still wins over a live flow" do
      pid = flow()

      selected =
        Selector.select_transport(
          uri(tp_pid: pid, tp_module: FakeFlow, params: %{"unittest" => "1"})
        )

      refute_flow_used(selected, pid)
      assert selected.tp_module == SIP.Test.Transport.Mockup
    end
  end

  describe "level 2 — an already resolved destination skips DNS" do
    test "destip + destport: the stored destination is kept and the transport launched" do
      selected =
        Selector.select_transport(
          uri(destip: {10, 0, 0, 9}, destport: 41_235, destproto: "UDP", tp_module: FakeDest)
        )

      # kept as given — the resolver would have overwritten them from the host
      assert selected.destip == {10, 0, 0, 9}
      assert selected.destport == 41_235
      assert is_pid(selected.tp_pid)
      assert Process.alive?(selected.tp_pid)
    end

    test "no destproto ⇒ UDP (decision §16.6)" do
      selected =
        Selector.select_transport(
          uri(destip: {10, 0, 0, 10}, destport: 41_236, tp_module: FakeDest)
        )

      assert selected.destproto == "UDP"
      assert is_pid(selected.tp_pid)
    end

    test "a destport of 0 is not a resolved destination" do
      # Falls through to resolution, which stamps the transport module it resolved
      # over the one given. The stamped ADDRESS is no evidence either way:
      # `SIP.Resolver.resolve/2` deliberately keeps a destip carried without a
      # port and only completes the port.
      result = Selector.select_transport(uri(destip: {10, 0, 0, 9}, tp_module: FakeDest))
      refute match?(%SIP.Uri{tp_module: FakeDest}, result)
    end
  end

  describe "an unreliable transport has one instance per family" do
    test "the name carries the family, and the two do not collide" do
      assert Selector.unreliable_instance_name("UDP", :ipv4) == "UDP_ipv4"
      assert Selector.unreliable_instance_name("UDP", :ipv6) == "UDP_ipv6"

      refute Selector.unreliable_instance_name("UDP", :ipv4) ==
               Selector.unreliable_instance_name("UDP", :ipv6)
    end

    test "two destinations of different families get two instances" do
      v4 =
        uri(destip: {192, 0, 2, 1}, destport: 5060, destproto: "UDPFAKE", tp_module: FakeDatagram)

      v6 =
        uri(
          destip: {0x2001, 0xDB8, 0, 0, 0, 0, 0, 1},
          destport: 5060,
          destproto: "UDPFAKE",
          tp_module: FakeDatagram
        )

      assert %SIP.Uri{tp_pid: pid4} = Selector.select_transport(v4)
      assert %SIP.Uri{tp_pid: pid6} = Selector.select_transport(v6)

      assert is_pid(pid4) and is_pid(pid6)

      # The whole point: a v6 datagram must not be handed the v4 socket, which
      # would answer :eafnosupport.
      refute pid4 == pid6
    end

    test "a second destination of the same family reuses its instance" do
      one =
        uri(
          destip: {192, 0, 2, 8},
          destport: 5060,
          destproto: "UDPFAKE2",
          tp_module: FakeDatagram
        )

      two =
        uri(
          destip: {192, 0, 2, 9},
          destport: 5062,
          destproto: "UDPFAKE2",
          tp_module: FakeDatagram
        )

      assert %SIP.Uri{tp_pid: pid} = Selector.select_transport(one)
      assert %SIP.Uri{tp_pid: ^pid} = Selector.select_transport(two)
    end
  end

  describe "TLS flow identity and policy" do
    defp tls_uri(domain, port) do
      uri(
        domain: domain,
        destip: {192, 0, 2, 60},
        destport: port,
        destproto: "TLS",
        tp_module: FakeTLS
      )
    end

    test "the same identity and endpoint reuse their flow" do
      one = tls_uri("one.example", 46_001)
      two = tls_uri("one.example", 46_001)

      assert %SIP.Uri{tp_pid: pid} = Selector.select_transport(one)
      assert %SIP.Uri{tp_pid: ^pid} = Selector.select_transport(two)
    end

    test "two DNS identities on one IP and port never share a handshake" do
      assert %SIP.Uri{tp_pid: one_pid} =
               Selector.select_transport(tls_uri("one.example", 46_002))

      assert %SIP.Uri{tp_pid: two_pid} =
               Selector.select_transport(tls_uri("two.example", 46_002))

      refute one_pid == two_pid

      assert {_, 46_002, {:dns, "one.example"}} = :sys.get_state(one_pid)
      assert {_, 46_002, {:dns, "two.example"}} = :sys.get_state(two_pid)
    end

    test "changing verification policy cannot reuse the old flow" do
      one = tls_uri("policy.example", 46_003)
      assert %SIP.Uri{tp_pid: old_pid} = selected = Selector.select_transport(one)

      Application.put_env(:elixip2, :tls_verify, false)

      # The already-resolved URI cannot silently keep its old-policy tp_pid.
      assert Selector.select_transport(selected) == :invalidtransport

      # A fresh selection opens a new flow under the new policy instead.
      assert %SIP.Uri{tp_pid: new_pid} = Selector.select_transport(one)
      refute old_pid == new_pid
    end

    test "an outbound tp_pid cannot be reassigned to another TLS identity" do
      SIP.Test.SecuritySink.install()

      assert %SIP.Uri{tp_pid: pid} =
               selected = Selector.select_transport(tls_uri("one.example", 46_004))

      assert %SIP.Uri{tp_pid: ^pid} = Selector.select_transport(selected)

      tampered = %{selected | tls_identity: {:dns, "other.example"}}
      assert Selector.select_transport(tampered) == :invalidtransport

      # HIGH-04: the refused reassignment is an identity_mismatch incident —
      # the refused handshake stays named in security.log, not only refused.
      assert_receive {:incident, incident}, 1_000
      assert incident.type == :transport_error
      assert incident.reason == :identity_mismatch
      assert incident.proto == "TLS"
      assert incident.src == {192, 0, 2, 60}
      assert incident.port == 46_004
    end

    test "an unregistered inbound flow remains exempt from the outbound comparison" do
      pid = flow()

      inbound =
        uri(
          tp_pid: pid,
          tp_module: FakeFlow,
          destproto: "WSS",
          tls_identity: {:dns, "browser.example"}
        )

      assert %SIP.Uri{tp_pid: ^pid} =
               Selector.select_transport(%{inbound | tls_identity: {:dns, "other.example"}})
    end

    test "a direct IP literal keeps an IP identity" do
      ip_uri =
        uri(
          domain: "127.0.0.1",
          destip: {127, 0, 0, 1},
          destport: 46_005,
          destproto: "TLS",
          tp_module: FakeTLS
        )

      assert %SIP.Uri{tp_pid: pid} = Selector.select_transport(ip_uri)
      assert {{127, 0, 0, 1}, 46_005, {:ip, {127, 0, 0, 1}}} = :sys.get_state(pid)
    end

    test "selection stamps the canonical direct identity and its provenance" do
      assert %SIP.Uri{} = selected = Selector.select_transport(tls_uri("direct.example", 46_006))
      assert selected.tls_identity == {:dns, "direct.example"}
      assert selected.tls_identity_source == :direct
    end

    test "an SRV target keeps the service identity and rejects a target identity" do
      target =
        %SIP.Uri{
          tls_uri("host.provider.net", 46_007)
          | tls_identity: {:dns, "service.example"},
            tls_identity_source: {:srv, "service.example"}
        }

      assert %SIP.Uri{} = selected = Selector.select_transport(target)
      assert selected.tls_identity == {:dns, "service.example"}
      assert selected.tls_identity_source == {:srv, "service.example"}
      assert {_, 46_007, {:dns, "service.example"}} = :sys.get_state(selected.tp_pid)

      tampered = %{target | tls_identity: {:dns, "host.provider.net"}}
      assert Selector.select_transport(tampered) == :invalidtransport
    end

    test "changing the configured proxy invalidates its cached flow" do
      proxy = %SIP.Uri{domain: "proxy-one.example", port: 5061, proto: "TLS"}
      Application.put_env(:elixip2, :proxyuri, proxy)
      Application.put_env(:elixip2, :proxyusesrv, false)

      target =
        %SIP.Uri{
          tls_uri("recipient.example", 5061)
          | tls_identity: {:dns, "proxy-one.example"},
            tls_identity_source: :proxy
        }

      assert %SIP.Uri{} = selected = Selector.select_transport(target)

      Application.put_env(:elixip2, :proxyuri, %{proxy | domain: "proxy-two.example"})
      assert Selector.select_transport(selected) == :invalidtransport
    end

    test "rotating a private CA at the same path changes the flow policy" do
      path =
        Path.join(
          System.tmp_dir!(),
          "elixip-selector-ca-#{System.unique_integer([:positive])}.pem"
        )

      File.write!(path, "first CA")
      on_exit(fn -> File.rm(path) end)
      Application.put_env(:elixip2, :tls_cacertfile, path)

      target = tls_uri("rotation.example", 46_008)
      assert %SIP.Uri{} = selected = Selector.select_transport(target)
      old_pid = selected.tp_pid

      File.write!(path, "second CA")
      assert Selector.select_transport(selected) == :invalidtransport
      assert %SIP.Uri{tp_pid: new_pid} = Selector.select_transport(target)
      refute new_pid == old_pid
    end

    test "direct and SRV provenance never share a flow with the same identity" do
      direct =
        %SIP.Uri{
          tls_uri("service.example", 46_010)
          | tls_identity: {:dns, "service.example"},
            tls_identity_source: :direct
        }

      srv = %{direct | tls_identity_source: {:srv, "service.example"}}

      assert %SIP.Uri{tp_pid: direct_pid} = selected_direct = Selector.select_transport(direct)
      assert %SIP.Uri{tp_pid: srv_pid} = Selector.select_transport(srv)
      refute direct_pid == srv_pid

      assert Selector.reselect_transport(%{
               selected_direct
               | tls_identity_source: {:srv, "service.example"}
             }) == :invalidtransport
    end

    test "reselecting a dead reliable flow never launches a replacement" do
      target = tls_uri("dead-reliable.example", 46_011)
      assert %SIP.Uri{tp_pid: pid} = selected = Selector.select_transport(target)
      assert [registry_key] = Registry.keys(Registry.SIPTransport, pid)
      ref = Process.monitor(pid)
      GenServer.stop(pid)
      assert_receive {:DOWN, ^ref, :process, ^pid, _reason}, 1_000

      assert Selector.reselect_transport(selected) == :invalidtransport
      refute Process.alive?(pid)

      assert SIP.Test.Wait.until(fn ->
               Registry.lookup(Registry.SIPTransport, registry_key) == []
             end)
    end

    test "WSS refuses an IP destination paired with a DNS identity" do
      target = %SIP.Uri{tls_uri("wss.example", 46_009) | destproto: "WSS"}
      assert Selector.select_transport(target) == :invalidtransport
    end
  end
end
