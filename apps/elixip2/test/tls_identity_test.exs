defmodule SIP.Test.TLSIdentity do
  @moduledoc """
  The reference identity used for outbound TLS authentication is distinct from
  the SIP domain serialized in the R-URI. In particular, an outbound proxy is
  authenticated as the proxy, not as the ultimate recipient.
  """
  use ExUnit.Case, async: false

  alias SIP.Resolver

  setup do
    SIP.Test.AppEnv.preserve_proxy()
    Application.delete_env(:elixip2, :proxyuri)
    Application.delete_env(:elixip2, :proxyusesrv)
    :ok
  end

  test "a direct DNS name stays a DNS identity after its address becomes a tuple" do
    uri = %SIP.Uri{domain: "localhost", port: 5061, proto: "TLS"}

    assert %SIP.Uri{} = resolved = Resolver.resolve_and_add_dest(uri)
    assert is_tuple(resolved.destip)
    assert resolved.domain == "localhost"
    assert resolved.tls_identity == {:dns, "localhost"}
    assert resolved.tls_identity_source == :direct
  end

  test "an outbound TLS proxy supplies the identity while the R-URI domain is unchanged" do
    proxy = %SIP.Uri{domain: "localhost", port: 5061, proto: "TLS"}
    Application.put_env(:elixip2, :proxyuri, proxy)
    Application.put_env(:elixip2, :proxyusesrv, false)

    uri = %SIP.Uri{domain: "recipient.example", port: 5060, proto: "TLS"}

    assert %SIP.Uri{} = resolved = Resolver.resolve_and_add_dest(uri)
    assert is_tuple(resolved.destip)
    assert resolved.domain == "recipient.example"
    assert resolved.tls_identity == {:dns, "localhost"}
    assert resolved.tls_identity_source == :proxy
    assert resolved.destport == 5061
  end

  test "a proxy remains authoritative when the optional SRV key is absent" do
    proxy = %SIP.Uri{domain: "localhost", port: 5061, proto: "TLS"}
    Application.put_env(:elixip2, :proxyuri, proxy)
    Application.delete_env(:elixip2, :proxyusesrv)

    uri = %SIP.Uri{domain: "recipient.invalid", port: 5060, proto: "TLS"}
    assert %SIP.Uri{} = resolved = Resolver.resolve_and_add_dest(uri)
    assert resolved.destip == {127, 0, 0, 1}
    assert resolved.destport == 5061
    assert resolved.tls_identity == {:dns, "localhost"}
    assert resolved.tls_identity_source == :proxy
  end

  test "an outbound WSS proxy keeps its DNS identity for both SNI and the Host header" do
    proxy = %SIP.Uri{domain: "localhost", port: 8443, proto: "WSS"}
    Application.put_env(:elixip2, :proxyuri, proxy)
    Application.put_env(:elixip2, :proxyusesrv, false)

    uri = %SIP.Uri{domain: "recipient.example", proto: "WSS"}

    assert %SIP.Uri{} = resolved = Resolver.resolve_and_add_dest(uri)
    assert resolved.destip == "localhost"
    assert resolved.domain == "recipient.example"
    assert resolved.tls_identity == {:dns, "localhost"}
    assert resolved.destport == 8443
  end

  test "a per-peer proxy resolution ignores the global proxy and keeps its provenance" do
    global = %SIP.Uri{domain: "localhost", port: 5099, proto: "TLS"}
    Application.put_env(:elixip2, :proxyuri, global)
    Application.put_env(:elixip2, :proxyusesrv, false)

    peer = %SIP.Uri{
      domain: "localhost",
      port: 5061,
      proto: "TLS",
      tls_identity: {:dns, "localhost"},
      tls_identity_source: :peer_proxy
    }

    assert %SIP.Uri{} =
             resolved =
             Resolver.resolve_and_add_dest(peer, ignore_global_proxy: true)

    assert resolved.destip == {127, 0, 0, 1}
    assert resolved.destport == 5061
    assert resolved.tls_identity == {:dns, "localhost"}
    assert resolved.tls_identity_source == :peer_proxy
  end

  test "a direct IP literal remains an IP identity" do
    uri = %SIP.Uri{domain: "127.0.0.1", port: 5061, proto: "TLS"}

    assert %SIP.Uri{} = resolved = Resolver.resolve_and_add_dest(uri)
    assert resolved.destip == {127, 0, 0, 1}
    assert resolved.tls_identity == {:ip, {127, 0, 0, 1}}
  end
end
