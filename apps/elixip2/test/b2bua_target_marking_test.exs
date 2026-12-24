defmodule SIP.Test.B2buaTargetMarking do
  @moduledoc """
  `docs/design/DESIGN-FRAMEWORK.md`, "Network profiles": every target of a Peer is
  resolved and marked with its side of the network **before** any of them is
  attempted.

  The media server a leg is placed on follows from that mark, and one server
  serves the whole session, so the marks of all the targets have to be known
  together — not discovered one attempt at a time.

  Not `async`: `:internal_networks` is node-wide.
  """
  use ExUnit.Case, async: false

  alias SIP.Session.B2bua

  setup do
    previous = Application.fetch_env(:elixip2, :internal_networks)
    SIP.Test.AppEnv.preserve_proxy()
    Application.delete_env(:elixip2, :proxyuri)
    Application.delete_env(:elixip2, :proxyusesrv)

    on_exit(fn ->
      case previous do
        {:ok, v} -> Application.put_env(:elixip2, :internal_networks, v)
        :error -> Application.delete_env(:elixip2, :internal_networks)
      end
    end)

    :ok
  end

  defp uri(text) do
    {:ok, uri} = SIP.Uri.parse(text)
    uri
  end

  describe "resolve_and_mark/1" do
    test "a name that resolves gets its address and its side" do
      Application.put_env(:elixip2, :internal_networks, [{{127, 0, 0, 0}, 8}])

      marked = B2bua.resolve_and_mark(uri("sip:bob@localhost:5070"))

      assert marked.destip == {127, 0, 0, 1}
      assert marked.net_side == :internal
    end

    test "the same target is public once the node is told nothing" do
      Application.delete_env(:elixip2, :internal_networks)

      marked = B2bua.resolve_and_mark(uri("sip:bob@localhost:5070"))

      assert marked.destip == {127, 0, 0, 1}
      assert marked.net_side == :public
    end

    test "a target already carrying its destination keeps it, and is marked" do
      # A registrar contact: storing the registration flow is the whole point, so
      # nothing re-resolves it.
      Application.put_env(:elixip2, :internal_networks, [{{10, 0, 0, 0}, 8}])

      stored = %SIP.Uri{uri("sip:bob@example.invalid") | destip: {10, 4, 5, 6}, destport: 5060}
      marked = B2bua.resolve_and_mark(stored)

      assert marked.destip == {10, 4, 5, 6}
      assert marked.destport == 5060
      assert marked.net_side == :internal
    end

    # The shape a routing script writes — no `:port` anywhere. It used to come
    # out of here with `destport: nil`, which travelled through the selector and
    # the transaction down to SIP.Transport.send_msg/4; that one takes an integer
    # and nothing else, so the INVITE never went out and the leg was answered 488.
    test "a target built field by field is given a usable port" do
      Application.put_env(:elixip2, :internal_networks, [{{127, 0, 0, 0}, 8}])

      marked = B2bua.resolve_and_mark(%SIP.Uri{userpart: "bob", domain: "localhost"})

      assert marked.destip == {127, 0, 0, 1}
      assert marked.destport == 5060
      assert marked.net_side == :internal
    end

    test "a target stamped with an address but no port keeps the address" do
      # The address is the routing decision — a stored flow, a configured next
      # hop — so it stands; only the missing port is completed.
      Application.put_env(:elixip2, :internal_networks, [{{10, 0, 0, 0}, 8}])

      stored = %SIP.Uri{uri("sip:bob@example.invalid") | destip: {10, 4, 5, 6}, destport: nil}
      marked = B2bua.resolve_and_mark(stored)

      assert marked.destip == {10, 4, 5, 6}
      assert marked.destport == 5060
      assert marked.net_side == :internal
    end

    test "a target that cannot be resolved is left exactly as it was" do
      # It fails at its own turn, with the message it has always failed with: this
      # pass adds what it can and changes nothing else.
      before = uri("sip:bob@no-such-host.invalid:5070")
      assert B2bua.resolve_and_mark(before) == before
      assert before.net_side == nil
    end

    test "anything that is not a URI passes through" do
      assert B2bua.resolve_and_mark(:not_a_uri) == :not_a_uri
    end

    test "an unresolved target uses the configured proxy and its TLS identity" do
      Application.put_env(:elixip2, :internal_networks, [{{127, 0, 0, 0}, 8}])

      proxy = %SIP.Uri{domain: "localhost", port: 5071, proto: "TLS"}
      Application.put_env(:elixip2, :proxyuri, proxy)
      Application.put_env(:elixip2, :proxyusesrv, false)

      marked = B2bua.resolve_and_mark(uri("sip:bob@recipient.invalid:5060"))

      assert marked.destip == {127, 0, 0, 1}
      assert marked.destport == 5071
      assert marked.destproto == "TLS"
      assert marked.domain == "recipient.invalid"
      assert marked.tls_identity == {:dns, "localhost"}
      assert marked.tls_identity_source == :proxy
      assert marked.net_side == :internal
    end

    test "a pre-resolved target keeps its address and identity despite a global proxy" do
      proxy = %SIP.Uri{domain: "localhost", port: 5071, proto: "TLS"}
      Application.put_env(:elixip2, :proxyuri, proxy)
      Application.put_env(:elixip2, :proxyusesrv, false)

      stored = %SIP.Uri{
        uri("sip:bob@recipient.invalid")
        | destip: {10, 4, 5, 6},
          destport: 5060,
          destproto: "TLS",
          tls_identity: {:dns, "stored.example"},
          tls_identity_source: :direct
      }

      marked = B2bua.resolve_and_mark(stored)
      assert marked.destip == {10, 4, 5, 6}
      assert marked.destport == 5060
      assert marked.tls_identity == {:dns, "stored.example"}
      assert marked.tls_identity_source == :direct
    end

    test "WSS keeps the proxy hostname for Host while classifying its address" do
      Application.put_env(:elixip2, :internal_networks, [{{127, 0, 0, 0}, 8}])

      proxy = %SIP.Uri{domain: "localhost", port: 8443, proto: "WSS"}
      Application.put_env(:elixip2, :proxyuri, proxy)
      Application.put_env(:elixip2, :proxyusesrv, false)

      target = %SIP.Uri{uri("sip:bob@recipient.invalid") | proto: "WSS"}
      marked = B2bua.resolve_and_mark(target)

      assert marked.destip == "localhost"
      assert marked.destport == 8443
      assert marked.tls_identity == {:dns, "localhost"}
      assert marked.tls_identity_source == :proxy
      assert marked.net_side == :internal
    end
  end

  describe "stamp_destination/2 — the side travels with the routing" do
    test "a :keep peer keeps its R-URI and takes the target's side" do
      # `:keep` is the trunk case, and an interconnect is exactly a trunk: the
      # R-URI stays what the caller asked for and only the routing comes from the
      # target. Dropping the mark here would lose it on the leg that needs it most.
      target = %SIP.Uri{
        uri("sip:trunk@peer.example")
        | destip: {10, 1, 1, 1},
          destport: 5060,
          destproto: "TCP",
          net_side: :internal
      }

      stamped = B2bua.stamp_destination(uri("sip:+33123456789@caller.example"), target)

      # The identity is the caller's...
      assert stamped.userpart == "+33123456789"
      assert stamped.domain == "caller.example"
      # ...and the whole resolved-routing cluster is the target's, mark included.
      assert stamped.destip == {10, 1, 1, 1}
      assert stamped.destport == 5060
      assert stamped.destproto == "TCP"
      assert stamped.net_side == :internal
    end

    test "an unmarked target stamps no mark" do
      target = %SIP.Uri{uri("sip:trunk@peer.example") | destip: {8, 8, 8, 8}, destport: 5060}
      stamped = B2bua.stamp_destination(uri("sip:bob@caller.example"), target)

      assert stamped.net_side == nil
    end

    test "the TLS identity and its provenance travel with the destination" do
      target = %SIP.Uri{
        uri("sip:trunk@proxy.example")
        | destip: "proxy.example",
          destport: 8443,
          destproto: "WSS",
          tls_identity: {:dns, "proxy.example"},
          tls_identity_source: :proxy,
          net_side: :internal
      }

      stamped = B2bua.stamp_destination(uri("sip:bob@recipient.example"), target)
      assert stamped.domain == "recipient.example"
      assert stamped.destip == "proxy.example"
      assert stamped.destproto == "WSS"
      assert stamped.tls_identity == {:dns, "proxy.example"}
      assert stamped.tls_identity_source == :proxy
    end
  end

  describe "b2bua_resolve/1 and what an unresolved peer means" do
    alias SIP.B2bua.Peer

    defp ctx, do: %SIP.Context{}

    test "resolving fills the rungs and marks them" do
      Application.put_env(:elixip2, :internal_networks, [{{127, 0, 0, 0}, 8}])

      peer = %Peer{uris: [uri("sip:bob@localhost:5070")]}
      out = B2bua.do_resolve_peer(ctx(), peer)

      assert out.lasterr == :ok
      assert %Peer{resolved: [[target]]} = SIP.Context.appdata_get(out, :resolved_peer)
      assert target.destip == {127, 0, 0, 1}
      assert target.net_side == :internal
    end

    test "a resolved WSS name remains usable for media profiling" do
      Application.put_env(:elixip2, :internal_networks, [{{127, 0, 0, 0}, 8}])

      peer = %Peer{uris: [%SIP.Uri{uri("sip:bob@localhost:8443") | proto: "WSS"}]}
      out = B2bua.do_resolve_peer(ctx(), peer)

      assert out.lasterr == :ok
      assert %Peer{resolved: [[target]]} = SIP.Context.appdata_get(out, :resolved_peer)
      assert target.destip == "localhost"
      assert B2bua.resolved_profiles(out) == [{:ipv4, :internal}]
    end

    test "the profiles a resolved peer needs, deduplicated" do
      Application.put_env(:elixip2, :internal_networks, [{{127, 0, 0, 0}, 8}])

      peer = %Peer{uris: [uri("sip:a@localhost:5070"), uri("sip:b@localhost:5071")]}
      out = B2bua.do_resolve_peer(ctx(), peer)

      # Both targets land on loopback, so one profile — a media server carrying
      # internalv4 serves them both.
      assert B2bua.resolved_profiles(out) == [{:ipv4, :internal}]
    end

    test "a context that resolved nothing constrains nothing" do
      assert B2bua.resolved_profiles(ctx()) == []
    end

    test "no target resolvable is a routing failure, said as one" do
      peer = %Peer{uris: [uri("sip:bob@no-such-host.invalid:5070")]}
      out = B2bua.do_resolve_peer(ctx(), peer)

      assert out.lasterr == :no_target_resolved
    end

    test "every shape b2bua_forward accepts is accepted here" do
      Application.put_env(:elixip2, :internal_networks, [{{127, 0, 0, 0}, 8}])

      for shape <- [
            "sip:bob@localhost:5070",
            uri("sip:bob@localhost:5070"),
            [uri("sip:bob@localhost:5070")]
          ] do
        out = B2bua.do_resolve_peer(ctx(), shape)
        assert out.lasterr == :ok, "refused #{inspect(shape)}"

        assert %Peer{resolved: [[%SIP.Uri{net_side: :internal}]]} =
                 SIP.Context.appdata_get(out, :resolved_peer)
      end
    end

    test "no peer, and a peer that is not one, are stated rather than raised" do
      assert B2bua.do_resolve_peer(ctx(), nil).lasterr == {:b2bua, :no_target}
      assert B2bua.do_resolve_peer(ctx(), 42).lasterr == {:b2bua, :bad_peer, 42}
    end

    test "the profiles the outbound leg will need, in the order the hunt walks them" do
      Application.put_env(:elixip2, :internal_networks, [{{127, 0, 0, 0}, 8}])

      peer = %Peer{uris: [uri("sip:a@localhost:5070")]}
      out = B2bua.do_resolve_peer(ctx(), peer)

      # What target_profile_opts/1 turns into `address_profile:` for the leg, and
      # what checkout/2 is constrained with. Same list, one source.
      assert B2bua.resolved_profiles(out) == [{:ipv4, :internal}]
      assert MediaServer.profile_name(:ipv4, :internal) == "internalv4"
    end

    test "resolving twice is idempotent" do
      peer = %Peer{uris: [uri("sip:bob@localhost:5070")]}
      once = B2bua.do_resolve_peer(ctx(), peer)
      resolved = SIP.Context.appdata_get(once, :resolved_peer)

      twice = B2bua.do_resolve_peer(once, resolved)

      assert SIP.Context.appdata_get(twice, :resolved_peer) == resolved
      assert twice.lasterr == :ok
    end
  end
end
