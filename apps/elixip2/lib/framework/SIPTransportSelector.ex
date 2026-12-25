defmodule SIP.Transport.Selector do
  @moduledoc "Selection of transport given a SIP URI"
  alias SIP.NetUtils

  require SIP.Uri
  require Registry
  require Logger

  @transport_map %{
    "UDP" => SIP.Transport.UDP,
    "TCP" => SIP.Transport.TCP,
    "TLS" => SIP.Transport.TLS,
    "WS" => SIP.Transport.WS,
    "WSS" => SIP.Transport.WSS,
    "SCTP" => nil
  }

  def start() do
    # Make sure we know which DNS server to use
    SIP.Resolver.get_dns_default_dns_server()

    case Registry.start_link(keys: :unique, name: Registry.SIPTransport) do
      {:ok, pid} ->
        Logger.info("SIP transport layer started with PID #{inspect(pid)}")
        :ok

      {:error, {:already_started, _pid}} ->
        # Layer already running (e.g. started by a previous test module): treat as success
        :ok

      {code, _pid} ->
        Logger.error("SIP transport layer failed to start with error #{code}")
        code
    end
  end

  @doc """
  The `Registry.SIPTransport` key an unreliable transport is registered under:
  one instance per protocol **and family**.

  A node binds one UDP socket per family
  (docs/design/DESIGN-SIPSTACK.md, "Addressing"), and a datagram leaves only through the socket
  of its destination's family — the other answers `:eafnosupport`. The name is
  built here so the listener that registers an instance and the selector that
  looks one up cannot disagree.
  """
  @spec unreliable_instance_name(binary(), :ipv4 | :ipv6) :: binary()
  def unreliable_instance_name(proto, family) when is_binary(proto) and family in [:ipv4, :ipv6],
    do: proto <> "_" <> Atom.to_string(family)

  # How many processes of a transport module exist, and which one a URI gets.
  #
  # The default is: one instance per connection for a reliable transport
  # (TCP/TLS/WSS — the name carries the peer), one per protocol AND FAMILY for an
  # unreliable one.
  #
  # A module may override it by exporting `select_instance/1`: given the resolved
  # URI it returns the instance name it wants, or nil to keep the default. That is
  # how the test mockup gives a suite two *distinct* peers — a B2BUA has two legs,
  # and with one shared instance the two directions answer each other's requests.
  defp instance_name(uri, destip) do
    case module_instance_name(uri) do
      name when is_binary(name) -> name
      _ -> default_instance_name(uri, destip)
    end
  end

  defp module_instance_name(uri) do
    # ensure_loaded? first: function_exported?/3 answers false for a module that
    # has simply not been loaded yet, and in a release-less run that is exactly
    # the state of the FIRST call — the very one that would then be misnamed,
    # silently, while every later one got it right.
    if Code.ensure_loaded?(uri.tp_module) and
         function_exported?(uri.tp_module, :select_instance, 1) do
      apply(uri.tp_module, :select_instance, [uri])
    end
  end

  defp default_instance_name(uri, destip) do
    if apply(uri.tp_module, :is_reliable, []) do
      base = uri.destproto <> "_" <> destip <> ":" <> Integer.to_string(uri.destport)

      if tls_transport?(uri) do
        # A TLS handshake authenticates an identity, not just an IP:port. Keep
        # its provenance and policy in the key too: direct/SRV/proxy resolution
        # must not share a flow merely because they happen to name the same
        # identity, and changing verification or the CA must not reuse one either.
        {base, tls_identity(uri), uri.tls_identity_source || :direct, tls_policy()}
      else
        base
      end
    else
      unreliable_instance_name(uri.destproto, dest_family(uri))
    end
  end

  @doc false
  def tls_transport?(%SIP.Uri{destproto: proto}) when proto in ["TLS", "WSS"], do: true

  def tls_transport?(%SIP.Uri{tp_module: mod})
      when mod in [SIP.Transport.TLS, SIP.Transport.WSS],
      do: true

  def tls_transport?(_uri), do: false

  defp tls_policy do
    if SIP.Transport.ImplHelpers.tls_verify!() do
      case Application.fetch_env(:elixip2, :tls_cacertfile) do
        :error ->
          {true, :public, public_ca_fingerprint()}

        {:ok, path} when is_binary(path) and path != "" ->
          case File.read(path) do
            {:ok, contents} ->
              # The path alone is not a policy: rotating the contents at the
              # same path must not reuse a flow authenticated with the old CA.
              {true, {:private, path, :crypto.hash(:sha256, contents)}}

            {:error, _reason} ->
              raise ArgumentError, "TLS authority is not a readable file: #{path}"
          end

        {:ok, other} ->
          raise ArgumentError, "invalid TLS authority: #{inspect(other)}"
      end
    else
      # A CA is irrelevant when verification is explicitly disabled. Keeping it
      # out of the key also avoids reading an unused, possibly stale, file.
      {false, :disabled}
    end
  end

  defp public_ca_fingerprint do
    version = Application.spec(:certifi, :vsn) || :unknown
    key = {__MODULE__, :public_ca_fingerprint, version}

    case :persistent_term.get(key, nil) do
      nil ->
        fingerprint =
          :crypto.hash(:sha256, :erlang.term_to_binary(:certifi.cacerts()))

        :persistent_term.put(key, fingerprint)
        fingerprint

      fingerprint ->
        fingerprint
    end
  end

  @doc false
  # Typed reference identity for an outbound TLS/WSS leg. An explicit identity
  # wins; otherwise infer it from the URI domain, then from a literal destination.
  # DNS remains DNS after resolution: destip being an IP tuple must never turn a
  # dNSName identity into an iPAddress one.
  def tls_identity(%SIP.Uri{} = uri) do
    identity =
      case uri.tls_identity do
        nil -> inferred_tls_identity(uri)
        {:dns, name} = identity when is_binary(name) and name != "" -> identity
        {:ip, ip} = identity when is_tuple(ip) -> identity
        other -> raise ArgumentError, "invalid TLS reference identity: #{inspect(other)}"
      end

    validate_identity_destination!(identity, uri.destip)
  end

  # Recompute the reference identity from its provenance before reusing or
  # launching a flow. A direct identity is explicit routing state and survives
  # B2BUA/dialog copies; proxy and SRV identities are anchored to their current
  # service configuration, so changing either cannot silently reuse a flow.
  #
  # HIGH-04: :error means the identity could not be re-verified — a leg once
  # authenticated for a proxy whose configuration no longer matches, an SRV
  # target rewriting the name a handshake is verified for, a stored identity
  # that no longer canonicalizes. That refusal is a security event: the flow is
  # dropped rather than silently reassigned, and security.log carries it.
  defp canonical_tls_uri(%SIP.Uri{} = uri) do
    if tls_transport?(uri) do
      with {:ok, identity, source} <- expected_tls_identity(uri),
           :ok <- validate_canonical_destination(uri, identity) do
        {:ok, %SIP.Uri{uri | tls_identity: identity, tls_identity_source: source}}
      else
        _ ->
          report_identity_mismatch(uri)
          :error
      end
    else
      {:ok, uri}
    end
  rescue
    ArgumentError ->
      report_identity_mismatch(uri)
      :error
  end

  defp report_identity_mismatch(%SIP.Uri{} = uri) do
    SIP.Transport.ImplHelpers.report_incident(
      :transport_error,
      String.upcase(uri.destproto || ""),
      uri.destip,
      uri.destport,
      :identity_mismatch
    )
  end

  defp expected_tls_identity(%SIP.Uri{tls_identity_source: source} = uri)
       when source in [nil, :direct] do
    case tls_identity(uri) do
      nil -> :error
      identity -> {:ok, identity, :direct}
    end
  end

  defp expected_tls_identity(%SIP.Uri{tls_identity_source: {:srv, service}} = uri) do
    source = {:srv, service}
    stored_identity(uri, inferred_tls_identity(%SIP.Uri{domain: service}), source)
  end

  defp expected_tls_identity(%SIP.Uri{tls_identity_source: :peer_proxy} = uri) do
    # A per-peer B2BUA proxy is explicit routing state, not the node-wide
    # :proxyuri. Its typed identity was anchored before any flow was selected;
    # require it to survive copies rather than inferring it from the R-URI.
    case uri.tls_identity do
      nil -> :error
      _identity -> {:ok, tls_identity(uri), :peer_proxy}
    end
  end

  defp expected_tls_identity(%SIP.Uri{tls_identity_source: :proxy} = uri) do
    with {:ok, proxy} <- configured_proxy(),
         identity when not is_nil(identity) <- tls_identity(proxy),
         :ok <- proxy_destination_matches?(uri, proxy) do
      stored_identity(uri, identity, :proxy)
    else
      _ -> :error
    end
  end

  defp expected_tls_identity(_uri), do: :error

  defp stored_identity(_uri, nil, _source), do: :error

  defp stored_identity(uri, expected, source) do
    case uri.tls_identity do
      nil -> {:ok, expected, source}
      ^expected -> {:ok, expected, source}
      _ -> :error
    end
  end

  defp configured_proxy do
    case Application.fetch_env(:elixip2, :proxyuri) do
      {:ok, %SIP.Uri{} = proxy} ->
        {:ok, proxy}

      {:ok, proxy} when is_binary(proxy) ->
        case SIP.Uri.parse(proxy) do
          {:ok, %SIP.Uri{} = parsed} -> {:ok, parsed}
          _ -> :error
        end

      _ ->
        :error
    end
  end

  defp proxy_destination_matches?(uri, proxy) do
    expected_port =
      if is_integer(proxy.destport) and proxy.destport > 0,
        do: proxy.destport,
        else: SIP.Uri.target_port(proxy)

    cond do
      uri.destport != expected_port ->
        :error

      not is_nil(uri.destproto) and SIP.Uri.get_transport(proxy) != uri.destproto ->
        :error

      true ->
        proxy_address_matches?(uri.destip, proxy.destip || proxy.domain)
    end
  end

  defp proxy_address_matches?(nil, _expected), do: :ok

  defp proxy_address_matches?(actual, expected) when is_tuple(actual) and is_tuple(expected),
    do: if(actual == expected, do: :ok, else: :error)

  defp proxy_address_matches?(actual, expected)
       when is_binary(actual) and is_binary(expected) do
    if String.downcase(actual) == String.downcase(expected), do: :ok, else: :error
  end

  defp proxy_address_matches?(actual, expected) when is_tuple(actual) and is_binary(expected) do
    case NetUtils.parse_address(expected) do
      {:ok, ip} -> if actual == ip, do: :ok, else: :error
      # A DNS proxy may already have been resolved to this tuple. Its typed
      # identity, checked above, is the anchor; the address is allowed to move.
      _ -> :ok
    end
  end

  defp proxy_address_matches?(actual, expected) when is_binary(actual) and is_tuple(expected) do
    case NetUtils.parse_address(actual) do
      {:ok, ip} -> if ip == expected, do: :ok, else: :error
      _ -> :error
    end
  end

  defp proxy_address_matches?(_actual, _expected), do: :error

  defp validate_canonical_destination(uri, identity) do
    validate_identity_destination!(identity, uri.destip)

    if wss_transport?(uri) and is_tuple(uri.destip) and match?({:dns, _}, identity) do
      # socket2 builds Host from the dial address. An IP tuple plus a DNS SNI
      # would therefore authenticate one name while sending HTTP Host for another.
      raise ArgumentError, "WSS requires a DNS destination when its TLS identity is DNS"
    end

    :ok
  end

  defp wss_transport?(%SIP.Uri{destproto: "WSS"}), do: true
  defp wss_transport?(%SIP.Uri{tp_module: SIP.Transport.WSS}), do: true
  defp wss_transport?(_uri), do: false

  defp inferred_tls_identity(%SIP.Uri{domain: domain}) when is_tuple(domain), do: {:ip, domain}

  defp inferred_tls_identity(%SIP.Uri{domain: domain}) when is_binary(domain) and domain != "" do
    case NetUtils.parse_address(domain) do
      {:ok, ip} -> {:ip, ip}
      _ -> {:dns, domain}
    end
  end

  defp inferred_tls_identity(%SIP.Uri{destip: destip}) when is_tuple(destip), do: {:ip, destip}

  defp inferred_tls_identity(%SIP.Uri{destip: destip}) when is_binary(destip) and destip != "" do
    case NetUtils.parse_address(destip) do
      {:ok, ip} -> {:ip, ip}
      _ -> {:dns, destip}
    end
  end

  defp inferred_tls_identity(_uri), do: nil

  defp validate_identity_destination!(nil, _destip), do: nil
  defp validate_identity_destination!({:dns, _name} = identity, _destip), do: identity

  defp validate_identity_destination!({:ip, expected} = identity, destip) do
    case destip do
      nil ->
        identity

      ^expected ->
        identity

      actual when is_tuple(actual) ->
        raise ArgumentError,
              "TLS IP identity #{inspect(expected)} does not match destination #{inspect(actual)}"

      actual when is_binary(actual) ->
        case NetUtils.parse_address(actual) do
          {:ok, ^expected} ->
            identity

          {:ok, other} ->
            raise ArgumentError,
                  "TLS IP identity #{inspect(expected)} does not match destination #{inspect(other)}"

          _ ->
            raise ArgumentError,
                  "TLS IP identity #{inspect(expected)} has a DNS destination #{inspect(actual)}"
        end

      _ ->
        raise ArgumentError, "invalid TLS destination #{inspect(destip)}"
    end
  end

  # The family a datagram to this URI must leave by, read off the resolved
  # address. `preferred_family/0` answers only when there is none to read — a
  # destination still named by a host name, which the mockup transport does.
  defp dest_family(uri) do
    NetUtils.address_family(uri.destip) || NetUtils.preferred_family()
  end

  defp destip_name(%SIP.Uri{destip: destip}) when is_tuple(destip),
    do: NetUtils.ip2string(destip)

  defp destip_name(%SIP.Uri{destip: destip}), do: destip

  defp find_or_launch_transport(uri = %SIP.Uri{}) do
    destip = destip_name(uri)
    instance_name = instance_name(uri, destip)

    transport_identity =
      if tls_transport?(uri), do: tls_identity(uri), else: uri.domain

    # Lookup a process matching the existing instance name
    Logger.debug(
      module: __MODULE__,
      message:
        "Looking for transport instance #{inspect(instance_name)} for dest #{destip}:#{uri.destport}"
    )

    case Registry.lookup(Registry.SIPTransport, instance_name) do
      [] ->
        # No such instance. Start a new transport.
        #
        # The third element is the typed TLS reference identity, not a duplicate
        # of the resolved address. With an outbound proxy it is the proxy's
        # identity; without one it is the original SIP domain (RFC 5922 §7.2).
        # Non-TLS transports keep receiving the URI domain and ignore it.
        name = {:via, Registry, {Registry.SIPTransport, instance_name}}

        case GenServer.start(
               uri.tp_module,
               {uri.destip, uri.destport, transport_identity},
               name: name
             ) do
          {:ok, t_pid} ->
            Logger.debug(
              "Started transport #{inspect(uri.tp_module)} process with PID #{inspect(t_pid)}"
            )

            {:ok, %SIP.Uri{uri | tp_pid: t_pid}}

          # Race between concurrent scenario instances: another one registered
          # the same transport instance first. Reuse the already-started pid.
          {:error, {:already_started, t_pid}} ->
            Logger.debug(
              "Transport #{inspect(uri.tp_module)} already started with PID #{inspect(t_pid)}, reusing it"
            )

            {:ok, %SIP.Uri{uri | tp_pid: t_pid}}

          {:error, :networkdown} ->
            Logger.error(
              module: __MODULE__,
              message: "Failed to start transport #{uri.destproto}: No network connection"
            )

            {:error, :failedtostart}

          # `destip` above, not `uri.destip`: a destination may still be a host
          # NAME here — a WSS or TLS leg keeps it, since that is what the Host
          # header and the certificate are checked against — and ip2string/1
          # takes a tuple. Naming the server we could not reach used to raise a
          # FunctionClauseError inside the rescue-wrapped selection, so the one
          # message saying WHICH server refused the connection was replaced by a
          # stack trace, and the caller saw only :invalidtransport.
          {:error, :cnxerror} ->
            dest = "sip:#{destip}:#{uri.destport};transport=#{String.downcase(uri.destproto)}"
            Logger.error(module: __MODULE__, message: "Unable to connect to SIP server #{dest}")
            {:error, :failedtostart}

          # A crash during init returns { reason, stacktrace }. Only format the
          # stacktrace when it actually is one — other { atom, term } shapes
          # (e.g. already_started carrying a pid) would otherwise blow up the
          # formatter with a Protocol.UndefinedError.
          {:error, {errtype, stacktrace}} when is_list(stacktrace) ->
            Logger.error(
              module: __MODULE__,
              message:
                "Failed to start transport #{uri.destproto}. Reported error #{inspect(errtype)}"
            )

            Logger.error(Exception.format(:error, {errtype, stacktrace}, stacktrace))
            {:error, :failedtostart}

          {:error, reason} ->
            Logger.error(
              module: __MODULE__,
              message:
                "Failed to start transport #{uri.destproto}. Reported error #{inspect(reason)}"
            )

            {:error, :failedtostart}
        end

      # Found one. Start return the pid
      [{t_pid, _}] ->
        if Process.alive?(t_pid) do
          {:ok, %SIP.Uri{uri | tp_pid: t_pid}}
        else
          Logger.warning("Found transport process with PID #{inspect(t_pid)} but it is dead.")
          name = {:via, Registry, {Registry.SIPTransport, instance_name}}

          {:ok, t_pid} =
            GenServer.start(
              uri.tp_module,
              {uri.destip, uri.destport, transport_identity},
              name: name
            )

          Logger.debug(
            "Started transport #{inspect(uri.tp_module)} process with PID #{inspect(t_pid)}"
          )

          {:ok, %SIP.Uri{uri | tp_pid: t_pid}}
        end
    end
  end

  @spec select_transport(binary() | %SIP.Uri{}) :: %SIP.Uri{} | atom()
  @doc "Select a transport module an option given a request URI"
  def select_transport(ruri), do: select_transport(ruri, [])

  def select_transport(ruri, opts) when is_binary(ruri) and is_list(opts) do
    case SIP.Uri.parse(ruri) do
      {:ok, parsed_uri} -> select_transport(parsed_uri, opts)
      {_errcode, %{}} -> :invaliduri
    end
  end

  def select_transport(ruri = %SIP.Uri{}, opts) when is_list(opts) do
    # Level 1 — send over an existing flow, short-circuiting everything below.
    case send_over_flow(ruri) do
      %SIP.Uri{} = flow_uri ->
        flow_uri

      :identity_mismatch ->
        :invalidtransport

      nil ->
        # A transaction revalidating a cached reliable flow must never turn a
        # death race into a new connection. If the old pid died before this lookup,
        # fail closed instead of falling through to find_or_launch_transport/1.
        if Keyword.get(opts, :existing_flow_only, false) and is_pid(ruri.tp_pid) do
          :invalidtransport
        else
          select_by_destination(ruri, opts)
        end
    end
  end

  @doc false
  # Revalidate a cached flow without permitting a replacement flow to be
  # launched if the original process dies before or during this selection.
  def reselect_transport(%SIP.Uri{} = ruri),
    do: select_transport(ruri, existing_flow_only: true)

  # An already-established flow (design §6.4, decision §16.6): the URI carries the
  # pid of a **live** transport process — an inbound connected transport (a NATed
  # browser's WSS/TCP/TLS spawned by a Listener) or a UDP socket already in use.
  # Use it as-is: no DNS resolution. Inbound connections are NOT registered in
  # `Registry.SIPTransport`; looking them up there would try to open a new
  # outbound connection to a NATed client. For an OUTBOUND registered flow we do
  # read the registry, but only to check that its typed TLS identity and policy
  # still match — otherwise a reused URI could reassign a handshake to another
  # name. Unregistered inbound flows remain exempt from that comparison.
  #
  # `Kelix.Mod.Registrar.lookup/1` stamps `tp_pid` (+ `tp_module`) from the stored
  # binding, so routing an inbound request to a registered contact takes this path.
  #
  # Requirements: the pid must be alive (a dead flow falls through — its binding is
  # purged anyway) and the transport module must be *known*, from `tp_module` or
  # from `destproto`. It is never guessed: with neither, we fall through rather
  # than send over a transport whose semantics we cannot name.
  #
  # The `unittest` marker keeps winning over everything (as it does over DNS
  # today), so unit-test URIs behave exactly as before.
  defp send_over_flow(%SIP.Uri{tp_pid: pid} = uri) when is_pid(pid) do
    with false <- unittest?(uri),
         true <- Process.alive?(pid),
         t_mod when not is_nil(t_mod) <- flow_module(uri),
         {:ok, flow_uri} <- flow_uri(uri, t_mod, pid),
         # Canonicalisation and registry checks can run long enough for the
         # owner to exit. Recheck after them; the caller's existing-flow-only
         # option then refuses the request instead of using or replacing it.
         true <- Process.alive?(pid) do
      Logger.debug(
        module: __MODULE__,
        message: "Sending over the existing #{inspect(t_mod)} flow #{inspect(pid)}"
      )

      %SIP.Uri{
        flow_uri
        | tp_module: t_mod,
          destproto: flow_uri.destproto || proto_str(t_mod)
      }
    else
      {:error, :identity_mismatch} -> :identity_mismatch
      _ -> nil
    end
  end

  defp send_over_flow(_uri), do: nil

  defp flow_uri(uri, t_mod, pid) do
    if tls_transport?(uri) or t_mod in [SIP.Transport.TLS, SIP.Transport.WSS] do
      case Registry.keys(Registry.SIPTransport, pid) do
        # Accepted by a listener: inbound flow, not an outbound registry entry.
        # It has no outbound reference identity to revalidate.
        [] ->
          {:ok, uri}

        registered_keys ->
          # Canonicalisation failure has already been reported inside
          # canonical_tls_uri; only the registry-key mismatch gets a second,
          # distinct event below. An incomplete destination (nil destip or a
          # non-positive port) is broken routing state, not a reassignment
          # attempt, and stays a plain refusal.
          case canonical_tls_uri(uri) do
            {:ok, canonical} when is_nil(canonical.destip) ->
              {:error, :identity_mismatch}

            {:ok, canonical} when is_integer(canonical.destport) and canonical.destport > 0 ->
              expected = instance_name(canonical, destip_name(canonical))

              if expected in registered_keys do
                {:ok, canonical}
              else
                # HIGH-04: a live flow whose registered instance key no longer
                # matches this URI — the handshake was made for another name or
                # policy. The request is refused, and the refusal is reported.
                report_identity_mismatch(canonical)
                {:error, :identity_mismatch}
              end

            {:ok, _incomplete} ->
              {:error, :identity_mismatch}

            :error ->
              {:error, :identity_mismatch}
          end
      end
    else
      {:ok, uri}
    end
  end

  defp flow_module(%SIP.Uri{tp_module: t_mod}) when not is_nil(t_mod), do: t_mod

  defp flow_module(%SIP.Uri{destproto: proto}) when is_binary(proto),
    do: Map.get(@transport_map, proto)

  defp flow_module(_uri), do: nil

  # "UDP" / "WSS" / … as the transports themselves spell it
  defp proto_str(t_mod), do: apply(t_mod, :transport_str, []) |> String.upcase()

  # A URI aimed at the in-process test mockup. Any non-empty `unittest` value
  # counts: `unittest=1` is the shared instance every existing suite uses, and any
  # other value names a peer of its own (see the mockup's `select_instance/1`).
  defp unittest?(uri) do
    case SIP.Uri.get_uri_param(uri, "unittest") do
      {:ok, value} when is_binary(value) and value != "" -> true
      _ -> false
    end
  end

  # Levels 2 and 3: resolve a destination (or take the one already resolved), then
  # find or launch the matching transport instance.
  defp select_by_destination(ruri = %SIP.Uri{}, opts) do
    newuri_or_err =
      cond do
        # Unit test: use the mockup transport. The module comes from the app env
        # so no test code is referenced (nor shipped) from the library — the test
        # suite sets it in test_helper.exs (SIP.Test.Transport.Mockup).
        unittest?(ruri) ->
          t_mod =
            Application.get_env(:elixip2, :unittest_transport) ||
              raise "R-URI carries unittest=1 but :elixip2, :unittest_transport is not configured"

          {:ok, destaddr} = SIP.NetUtils.parse_address("1.2.3.4")

          %SIP.Uri{
            ruri
            | destip: destaddr,
              destport: 5080,
              destproto: "UDPMockup",
              tp_module: t_mod
          }

        # Level 2 — the destination is already resolved (IP + port known: a stored
        # binding's `received`, a configured next hop). Skip DNS and use it as-is.
        # No `destproto` ⇒ UDP (decision §16.6).
        true ->
          case resolved_dest(ruri) do
            %SIP.Uri{} = resolved -> resolved
            # Level 3 — the historical path: resolve the R-URI (DNS/NAPTR/SRV).
            nil -> resolve_dest(ruri, opts)
          end
      end

    case newuri_or_err do
      %SIP.Uri{} = newuri ->
        case canonical_tls_uri(newuri) do
          {:ok, canonical} ->
            try do
              # Now obtain the transport pid and launch it if needed
              case find_or_launch_transport(canonical) do
                {:ok, selected} ->
                  selected

                {:error, err} ->
                  Logger.debug(
                    module: __MODULE__,
                    message: "failed to find and start #{ruri.tp_module} transport : #{err}"
                  )

                  :invalidtransport
              end
            rescue
              e ->
                Logger.error(
                  module: __MODULE__,
                  message: "Got an exception during #{ruri.destproto} transport selection"
                )

                Logger.error(Exception.format(:error, e, __STACKTRACE__))
                :invalidtransport
            end

          :error ->
            :invalidtransport
        end

      other ->
        other
    end
  end

  defp resolved_dest(%SIP.Uri{destip: destip, destport: destport} = uri)
       when not is_nil(destip) and is_integer(destport) and destport > 0 do
    proto = uri.destproto || "UDP"

    case uri.tp_module || Map.get(@transport_map, proto) do
      nil -> nil
      t_mod -> %SIP.Uri{uri | destproto: proto, tp_module: t_mod}
    end
  end

  defp resolved_dest(_uri), do: nil

  defp resolve_dest(ruri, opts) do
    case SIP.Resolver.resolve_and_add_dest(ruri, opts) do
      # Error
      err when err in [:nxdomain, :error] ->
        :invalidsipdestination

      # Resolution successful
      newruri ->
        t_mod = Map.get(@transport_map, newruri.destproto)

        if t_mod != nil do
          # Add transport module
          %SIP.Uri{newruri | tp_module: t_mod}
        else
          Logger.error(
            module: __MODULE__,
            message: "Transport #{ruri.destproto} is not supported."
          )

          :invalidtransport
        end
    end
  end
end
