defmodule SIP.Resolver do
  @moduledoc "DNS resolver for the SIP stack"
  alias SIP.NetUtils

  require SIP.Uri
  require Logger

  # ── SRV (RFC 2782) ───────────────────────────────────────────────────────────
  #
  # Ordering is kept PURE and public (`order_srv/1`): it is where all the logic
  # is, and testing it must not need a DNS server. The lookup around it does the
  # I/O and nothing else.

  @doc """
  Every destination an SRV record set names, in the order RFC 2782 wants them
  tried: priorities ascending, and within one priority the weighted draw applied
  **until the group is empty** rather than once — the weight orders a group for
  load balancing, it does not elect a single member. A caller that fails over
  therefore has the rest of the group to try before moving to the next priority.

  Takes the records as `:inet_res` returns them, `{priority, weight, port,
  target}`, and gives back `{port, target}` in the order to try.

  Pure: this is the seam that makes SRV testable without a resolver.
  """
  @spec order_srv([{integer(), integer(), integer(), charlist()}]) ::
          [{integer(), String.t()}]
  def order_srv(records) when is_list(records) do
    records
    |> group_by_priority()
    |> Enum.flat_map(fn {_priority, group} -> order_group(group) end)
    |> Enum.map(fn {_prio, _weight, port, target} -> {port, to_string(target)} end)
  end

  # Priorities ascending — the RFC's first ordering key.
  defp group_by_priority(srv_records) do
    srv_records
    |> Enum.group_by(fn {priority, _weight, _port, _target} -> priority end)
    |> Enum.sort_by(fn {priority, _group} -> priority end)
  end

  # RFC 2782 within one priority: weight-0 records are placed FIRST in the
  # running-sum order, which is what leaves them the small chance the algorithm
  # gives them instead of none at all.
  defp order_group(records) do
    {zero, positive} = Enum.split_with(records, fn {_p, w, _po, _t} -> w == 0 end)
    draw_by_weight(zero ++ positive, [])
  end

  defp draw_by_weight([], picked), do: Enum.reverse(picked)

  defp draw_by_weight(records, picked) do
    total = Enum.reduce(records, 0, fn {_p, weight, _po, _t}, sum -> sum + weight end)

    # "a uniform random number between 0 and the sum" — INCLUSIVE of 0, which is
    # how a weight-0 record can be drawn at all. `:rand.uniform/1` gives 1..n and
    # raises outright on 0, so an all-zero group (legal, and what an operator
    # that does not load-balance publishes) used to take the resolver down here.
    random = :rand.uniform(total + 1) - 1

    {record, rest} = take_at_running_sum(records, random)
    draw_by_weight(rest, [record | picked])
  end

  # The first record whose running sum reaches `random`, removed from the list.
  defp take_at_running_sum(records, random), do: take_at_running_sum(records, random, 0, [])

  defp take_at_running_sum([{_p, weight, _po, _t} = record | rest], random, sum, seen) do
    sum = sum + weight

    if sum >= random do
      {record, Enum.reverse(seen) ++ rest}
    else
      take_at_running_sum(rest, random, sum, [record | seen])
    end
  end

  # Unreachable while `random` cannot exceed the total, but a list is a list:
  # answer with what is left rather than raise.
  defp take_at_running_sum([], _random, _sum, seen) do
    case Enum.reverse(seen) do
      [record | rest] -> {record, rest}
      [] -> {nil, []}
    end
  end

  @doc """
  The destinations `_sip._<transport>.<domain>` names, ordered as `order_srv/1`
  says, as URIs still carrying a NAME — resolving all of them up front would be
  DNS traffic for hosts that may never be dialled. `:nosuchname` when the domain
  publishes no SRV record.
  """
  @spec srv_targets(%SIP.Uri{}) :: {:ok, [%SIP.Uri{}]} | :nosuchname
  def srv_targets(uri = %SIP.Uri{}) do
    case srv_lookup(uri) do
      [] ->
        :nosuchname

      records when is_list(records) ->
        srv_targets_from_records(uri, records)
    end
  end

  @doc false
  # Pure seam for the identity-preserving SRV rewrite, just as order_srv/1 is
  # the pure seam for RFC 2782 ordering. Production calls it after srv_lookup/1.
  def srv_targets_from_records(uri = %SIP.Uri{}, records) when is_list(records) do
    {tls_identity, tls_identity_source} = srv_identity(uri)

    targets =
      for {port, target} <- order_srv(records) do
        # The target is only the address to dial. The reference identity remains
        # the service domain (or the explicit outbound proxy), and no transport
        # state from a previous target may leak into this one.
        %SIP.Uri{
          uri
          | domain: target,
            port: port,
            destip: nil,
            destport: 0,
            tp_module: nil,
            tp_pid: nil,
            net_side: nil,
            tls_identity: tls_identity,
            tls_identity_source: tls_identity_source
        }
      end

    {:ok, targets}
  end

  defp srv_lookup(uri = %SIP.Uri{}) do
    transport_str = SIP.Uri.get_transport(uri) |> String.downcase()
    name = "_sip._" <> transport_str <> "." <> uri.domain

    case :inet_res.lookup(String.to_charlist(name), :in, :srv, nameserver_options()) do
      [] ->
        Logger.debug(module: __MODULE__, message: "SRV resolution for #{name} returns no records")
        []

      results when is_list(results) ->
        results
    end
  end

  @doc """
  The `idx`-th SRV destination of `uri`, resolved to `{ip, port}`.

  `idx` counts **destinations**, not priority groups: the flattened RFC 2782
  order of `order_srv/1`, so walking it is a failover list. Past the end it
  answers `:nosuchname` — "nothing more to try" — which is what a caller looping
  over it needs.

  (It used to be a priority-group index, and only ever answered for group 0: the
  head read `prio_idx = 0`, a pattern matching nothing else, so every other index
  raised. Past the end it raised too, on `Enum.at` returning nil.)
  """
  @spec resolve_srv_multiple(%SIP.Uri{}, non_neg_integer()) ::
          {tuple(), integer()} | {:error, any()} | :nosuchname | :nxdomain
  def resolve_srv_multiple(uri = %SIP.Uri{}, idx \\ 0) when is_integer(idx) and idx >= 0 do
    with {:ok, targets} <- srv_targets(uri),
         target when not is_nil(target) <- Enum.at(targets, idx) do
      resolve(target, false)
    else
      _ -> :nosuchname
    end
  end

  def resolve(uri = %SIP.Uri{}, _usesrv)
      when uri.destip != nil and is_integer(uri.destport) and uri.destport > 0 do
    {uri.destip, uri.destport}
  end

  # An address stamped without a port. The address IS the routing decision and
  # stands as it is — re-resolving the domain could send the request somewhere
  # else — and only the port is completed, from the URI or its scheme's default.
  #
  # The guard above used to read `destport != 0`, which nil satisfies: such a URI
  # was taken for fully resolved and the nil port went out as is.
  def resolve(uri = %SIP.Uri{}, _usesrv) when is_tuple(uri.destip) do
    {uri.destip, SIP.Uri.target_port(uri)}
  end

  def resolve(uri = %SIP.Uri{}, true) do
    case resolve_srv_multiple(uri, 0) do
      # SRV resolution successful but host returned in SRV record could not be resolved
      {:error, err} -> {:error, err}
      # SRV resolution successful and subsequent A resolution too
      {ip, port} -> {ip, port}
      # No SRV record. Try direct A / AAAA resolution
      :nosuchname -> resolve(uri, false)
    end
  end

  # The family this node can source from is asked for FIRST, and the other one
  # only when that record does not exist. Asking for A unconditionally sent an
  # IPv6-only node towards an IPv4 address it has no route to, on every
  # dual-stack name. `:nxdomain` — the bare atom, as callers match it — means
  # neither family answered.
  def resolve(uri = %SIP.Uri{}, false) do
    [first, second] = family_order(NetUtils.preferred_family())

    case getaddr(uri, first) do
      :nxdomain -> getaddr(uri, second)
      result -> result
    end
  end

  defp family_order(:ipv6), do: [:inet6, :inet]
  defp family_order(_family), do: [:inet, :inet6]

  defp getaddr(uri = %SIP.Uri{}, family) do
    case :inet.getaddr(String.to_charlist(uri.domain), family) do
      {:ok, ip} -> {ip, SIP.Uri.target_port(uri)}
      {:error, :nxdomain} -> :nxdomain
      {:error, err} -> {:error, err}
    end
  end

  # The system resolver by default: `:inet_res` reads /etc/resolv.conf, so an
  # IPv6-only node reaches its DNS server over IPv6 without being told to. The
  # `:nameserver` key overrides it — `get_dns_default_dns_server/0` sets it — and
  # it takes an IPv6 server too. It used to be forced to 8.8.8.8, which a node
  # with no IPv4 route cannot reach at all.
  defp nameserver_options() do
    case Application.fetch_env(:elixip2, :nameserver) do
      {:ok, ip} when is_tuple(ip) and (tuple_size(ip) == 4 or tuple_size(ip) == 8) ->
        [alt_nameservers: [{ip, 53}]]

      _ ->
        []
    end
  end

  def resolve_and_add_dest(uri = %SIP.Uri{}), do: resolve_and_add_dest(uri, [])

  def resolve_and_add_dest(uri = %SIP.Uri{}, opts) when is_list(opts) do
    {desturi, usesrv, proxy?} =
      if Keyword.get(opts, :ignore_global_proxy, false) do
        # A B2BUA peer's own outbound proxy wins over the node-wide default.
        {uri, false, false}
      else
        case Application.fetch_env(:elixip2, :proxyuri) do
          {:ok, proxy} ->
            # The presence of proxyuri is the security-relevant decision. A missing
            # companion key must not silently turn the leg into a direct connection.
            {proxy, Application.get_env(:elixip2, :proxyusesrv, false), true}

          :error ->
            Logger.debug(module: __MODULE__, message: "no SIP proxy configured")
            {uri, false, false}
        end
      end

    transport = SIP.Uri.get_transport(desturi)

    with {:ok, {tls_identity, tls_identity_source}} <-
           tls_identity_and_source(uri, desturi, proxy?),
         %SIP.Uri{} = resolved <-
           do_resolve_and_add_dest(uri, desturi, usesrv, transport) do
      %SIP.Uri{
        resolved
        | tls_identity: tls_identity,
          tls_identity_source: tls_identity_source
      }
    else
      :error -> :error
      other -> other
    end
  end

  defp do_resolve_and_add_dest(uri, desturi, _usesrv, transport)
       when transport in ["WS", "WSS"] do
    # We NEED to pass the name when using WSS or WS protocol. In particular, do
    # not replace it with an A/AAAA tuple: socket2 derives the HTTP Host header
    # from the dial address, while TLS still authenticates tls_identity.
    Logger.debug(
      module: __MODULE__,
      message: " #{desturi} uses Websocket transport. Resolution will be done by socket layer"
    )

    %SIP.Uri{
      uri
      | destip: desturi.domain,
        destport: SIP.Uri.target_port(desturi),
        destproto: transport
    }
  end

  defp do_resolve_and_add_dest(uri, desturi, usesrv, transport) do
    # For UDP, TCP, TLS use regular DNS resolution
    Logger.debug(module: __MODULE__, message: "resolving #{desturi} with trysrv=#{usesrv}")

    case resolve(desturi, usesrv) do
      {:error, err} ->
        Logger.debug(module: __MODULE__, message: "resolution error #{err}")
        :error

      :nxdomain ->
        Logger.debug(module: __MODULE__, message: "resolution failed")
        :nxdomain

      {ip, port} ->
        %SIP.Uri{uri | destip: ip, destport: port, destproto: transport}
    end
  end

  # The reference identity belongs to the destination we chose (the outbound
  # proxy when there is one), not automatically to the R-URI we are routing.
  # Keep DNS and IP literals typed: after DNS resolution destip is an IP tuple
  # too, but a DNS identity must still be sent as SNI and checked as a dNSName.
  # An SRV target carries {:srv, service_domain}; resolving its A/AAAA record
  # must not rewrite that identity to the target host.
  defp tls_identity_and_source(_uri, desturi, true) do
    identity_result(tls_identity(desturi), :proxy)
  end

  defp tls_identity_and_source(uri, _desturi, false) do
    case uri.tls_identity_source do
      :peer_proxy ->
        # The peer's explicit next hop is resolved directly by route_via/2;
        # unlike :proxy, it does not depend on the node-wide proxyuri env.
        identity_result(uri.tls_identity || tls_identity(uri), :peer_proxy)

      :proxy ->
        # A URI authenticated as a configured proxy cannot silently become a
        # direct connection when that proxy disappears from the configuration.
        report_identity_mismatch(uri)
        :error

      {:srv, service} = source ->
        expected = domain_identity(service)

        case uri.tls_identity do
          nil ->
            identity_result(expected, source)

          ^expected ->
            identity_result(expected, source)

          # A poisoned SRV target rewrote the name the handshake is verified
          # for; the stored identity wins and the resolution is refused.
          _ ->
            report_identity_mismatch(uri)
            :error
        end

      source when source in [nil, :direct] ->
        # An explicit direct identity is routing state copied by B2BUA/dialog
        # code; unlike the R-URI text, it must survive that copy unchanged.
        identity_result(uri.tls_identity || tls_identity(uri), :direct)

      _ ->
        report_identity_mismatch(uri)
        :error
    end
  end

  # HIGH-04: a TLS leg whose reference identity cannot be re-verified fails
  # closed here, before any connection is opened. That refusal is a security
  # event even though no socket ever existed: it is the SRV-poisoning and
  # proxy-downgrade defense firing.
  defp report_identity_mismatch(%SIP.Uri{} = uri) do
    SIP.Transport.ImplHelpers.report_incident(
      :transport_error,
      String.upcase(SIP.Uri.get_transport(uri) || ""),
      uri.destip,
      uri.destport,
      :identity_mismatch
    )
  end

  defp srv_identity(%SIP.Uri{tls_identity_source: source} = uri)
       when source in [:proxy, :peer_proxy] do
    {uri.tls_identity || tls_identity(uri), source}
  end

  defp srv_identity(%SIP.Uri{tls_identity_source: {:srv, service}}) do
    {domain_identity(service), {:srv, service}}
  end

  defp srv_identity(%SIP.Uri{domain: service}) do
    {domain_identity(service), {:srv, service}}
  end

  defp identity_result(nil, _source), do: :error
  defp identity_result(identity, source), do: {:ok, {identity, source}}

  defp domain_identity(domain) when is_tuple(domain), do: {:ip, domain}

  defp domain_identity(domain) when is_binary(domain) and domain != "" do
    case NetUtils.parse_address(domain) do
      {:ok, ip} -> {:ip, ip}
      _ -> {:dns, domain}
    end
  end

  defp domain_identity(_domain), do: nil

  defp tls_identity(%SIP.Uri{tls_identity: {:dns, name} = identity})
       when is_binary(name) and name != "",
       do: identity

  defp tls_identity(%SIP.Uri{tls_identity: {:ip, ip} = identity}) when is_tuple(ip), do: identity
  defp tls_identity(%SIP.Uri{domain: domain}), do: domain_identity(domain)
  defp tls_identity(_uri), do: nil

  @doc """
  Read the first nameserver the host is configured with into `:nameserver`, and
  give back the address as a string (`nil` when there is none to read).

  An unreadable or unparseable one leaves `:nameserver` unset, so `:inet_res`
  falls back on the system resolver instead of the node failing to boot. It used
  to be a bare match: a resolv.conf with no `nameserver` line, or one carrying a
  zone identifier (`fe80::1%eth0`, which `SIP.NetUtils.parse_address/1` refuses),
  crashed the boot of a node whose DNS was otherwise fine.
  """
  @spec get_dns_default_dns_server() :: binary() | nil
  def get_dns_default_dns_server() do
    dns_str =
      case System.get_env("OS") do
        "Windows_NT" -> windows_dns_server()
        _ -> linux_dns_server()
      end

    case dns_str && NetUtils.parse_address(dns_str) do
      {:ok, dns_addr} ->
        Logger.debug(module: __MODULE__, message: "DNS server that will be used: #{dns_str}")
        Application.put_env(:elixip2, :nameserver, dns_addr)

      _ ->
        Logger.notice(
          module: __MODULE__,
          message: "no usable nameserver found (#{inspect(dns_str)}); using the system resolver"
        )
    end

    dns_str
  end

  defp windows_dns_server() do
    getipcmd =
      ~c"powershell -Command \"Get-NetAdapter | Where-Object Status -eq 'Up' | ForEach-Object { Get-DnsClientServerAddress -InterfaceAlias $_.Name } | Select-Object -ExpandProperty ServerAddresses | Sort-Object -Unique
\""

    :os.cmd(getipcmd) |> List.to_string() |> String.split("\r\n") |> hd()
  end

  defp linux_dns_server() do
    with {:ok, content} <- File.read("/etc/resolv.conf"),
         line when is_binary(line) <-
           content |> String.split("\n") |> Enum.find(&String.starts_with?(&1, "nameserver")) do
      line |> String.trim() |> String.split(" ") |> List.last()
    else
      _ -> nil
    end
  end
end
