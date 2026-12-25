defmodule Kelix.Mod.RegistrarTest do
  # async: false — Kelix.Mod.Registrar is a named singleton, shared with
  # registrar_script_test; serialize to avoid concurrent start_supervised.
  use ExUnit.Case, async: false

  alias Kelix.Mod.Registrar
  alias Kelix.Mod.Registrar.Contact
  alias SIP.B2bua.Peer

  @domain "example.com"

  # An inbound REGISTER: the R-URI carries the REAL transport info (destip/port/
  # proto/tp_pid, attached by the stack), the Contact carries the UA's announced
  # (possibly private) address, and To is the AOR.
  defp register(user, contact_host, opts \\ []) do
    %{
      method: :REGISTER,
      to: %SIP.Uri{userpart: user, domain: @domain},
      ruri: %SIP.Uri{
        userpart: user,
        domain: @domain,
        destip: Keyword.get(opts, :destip, {1, 2, 3, 4}),
        destport: Keyword.get(opts, :destport, 5060),
        destproto: Keyword.get(opts, :destproto, "UDP"),
        tp_pid: Keyword.get(opts, :flow, self()),
        tp_module: Keyword.get(opts, :tp_module)
      },
      contact: contact_uri(user, contact_host, Keyword.get(opts, :q)),
      expires: Keyword.get(opts, :expires, 3600),
      callid: Keyword.get(opts, :callid, "call-1")
    }
  end

  # An inbound INVITE for an AOR — what `targets/2` reads the AOR out of.
  defp invite(user, domain \\ @domain) do
    %{method: :INVITE, ruri: %SIP.Uri{userpart: user, domain: domain}, callid: "call-2"}
  end

  # A Contact, optionally carrying the `q` preference parameter (RFC 3261 §20.10).
  defp contact_uri(user, host, nil),
    do: %SIP.Uri{userpart: user, domain: host, port: 5060}

  # `q` is a Contact HEADER parameter (`c-p-q`, RFC 3261 §25.1), hence
  # set_header_param/3 — as a URI parameter it would be part of the address and
  # ride along onto the dialable URI, which is what §16.6 forbids.
  defp contact_uri(user, host, q),
    do: SIP.Uri.set_header_param(contact_uri(user, host, nil), "q", to_string(q))

  # A stand-in for a REGISTER dialog. It honours the one part of the dialog
  # contract this module uses — `SIP.Dialog.terminate/2` — by reporting it and
  # stopping, as SIP.DialogImpl does.
  defmodule FakeDialog do
    use GenServer

    def start(owner), do: GenServer.start(__MODULE__, owner)

    @impl true
    def init(owner), do: {:ok, owner}

    @impl true
    def handle_cast({:terminate, reason}, owner) do
      send(owner, {:terminated, self(), reason})
      {:stop, :normal, owner}
    end
  end

  setup do
    pid = start_supervised!({Registrar, max_contacts_per_aor: 2})
    %{pid: pid}
  end

  describe "save/2,4" do
    test "registers a contact and returns the granted expires" do
      assert {:registered, granted} = Registrar.save(register("alice", "10.0.0.9"), @domain)
      assert granted.aor == "alice"
      assert granted.expires == 3600
      assert [%Contact{}] = Registrar.bindings(@domain, "alice")
    end

    test "AOR is the To user-part, case-insensitive" do
      assert {:registered, _} = Registrar.save(register("Bob", "10.0.0.9"), @domain)
      assert [%Contact{}] = Registrar.bindings(@domain, "bob")
    end

    # SIPMsg parses `:ruri` and `:contact` into %SIP.Uri{} but leaves `:to` as the
    # RAW header string — so this, not the struct above, is the shape a REGISTER
    # coming off the wire actually has. Matching only the struct made every real
    # registration fail with "400 Missing To user-part".
    test "AOR is extracted from a raw To header string (the on-the-wire shape)" do
      req = %{
        register("carol", "10.0.0.9")
        | to: "<sip:Carol@#{@domain}>;tag=abc123"
      }

      assert {:registered, granted} = Registrar.save(req, @domain)
      assert granted.aor == "carol"
      assert [%Contact{}] = Registrar.bindings(@domain, "carol")
    end

    test "clamps a too-long expires to the max" do
      assert {:registered, granted} =
               Registrar.save(register("alice", "10.0.0.9", expires: 99_999), @domain)

      assert granted.expires == 3600
    end

    test "rejects an expires below the minimum" do
      assert {:error, {423, _}} =
               Registrar.save(register("alice", "10.0.0.9", expires: 30), @domain)
    end

    test "a refresh of the same contact does not duplicate the binding" do
      assert {:registered, _} = Registrar.save(register("alice", "10.0.0.9"), @domain)
      assert {:registered, _} = Registrar.save(register("alice", "10.0.0.9"), @domain)
      assert [_one] = Registrar.bindings(@domain, "alice")
    end

    test "a second distinct contact adds a binding" do
      assert {:registered, _} = Registrar.save(register("alice", "10.0.0.9"), @domain)
      assert {:registered, _} = Registrar.save(register("alice", "10.0.0.42"), @domain)
      assert length(Registrar.bindings(@domain, "alice")) == 2
    end

    test "exceeding max_contacts_per_aor is rejected" do
      assert {:registered, _} = Registrar.save(register("alice", "10.0.0.1"), @domain)
      assert {:registered, _} = Registrar.save(register("alice", "10.0.0.2"), @domain)
      assert {:error, {403, _}} = Registrar.save(register("alice", "10.0.0.3"), @domain)
    end

    test "a wildcard Contact with Expires: 0 removes every binding" do
      assert {:registered, _} = Registrar.save(register("alice", "10.0.0.1"), @domain)
      assert {:registered, _} = Registrar.save(register("alice", "10.0.0.2"), @domain)

      wildcard = %{register("alice", "unused") | contact: :*, expires: 0}
      assert {:unregistered, granted} = Registrar.save(wildcard, @domain)
      assert granted.expires == 0
      assert Registrar.bindings(@domain, "alice") == []
    end

    test "a wildcard Contact without Expires: 0 is refused, bindings untouched" do
      assert {:registered, _} = Registrar.save(register("alice", "10.0.0.1"), @domain)
      wildcard = %{register("alice", "unused") | contact: :*, expires: 3600}
      assert {:error, {400, _}} = Registrar.save(wildcard, @domain)
      assert length(Registrar.bindings(@domain, "alice")) == 1
    end

    test "a wildcard mixed with a real Contact is refused" do
      mixed = %{
        register("alice", "unused")
        | contact: [:*, %SIP.Uri{userpart: "alice", domain: "10.0.0.1"}],
          expires: 0
      }

      assert {:error, {400, _}} = Registrar.save(mixed, @domain)
    end

    test "unregister (expires 0) removes the AOR" do
      assert {:registered, _} = Registrar.save(register("alice", "10.0.0.9"), @domain)

      assert {:unregistered, granted} =
               Registrar.save(register("alice", "10.0.0.9", expires: 0), @domain)

      assert granted.expires == 0
      assert Registrar.bindings(@domain, "alice") == []
    end

    # RFC 3261 §10.3 step 7: an un-REGISTER removes the bindings it names. One
    # handset signing off must not un-register the subscriber's other devices.
    test "unregistering one contact leaves the AOR's other bindings" do
      assert {:registered, _} = Registrar.save(register("alice", "10.0.0.1"), @domain)

      assert {:registered, _} =
               Registrar.save(register("alice", "10.0.0.2", callid: "call-2"), @domain)

      assert {:registered, granted} =
               Registrar.save(register("alice", "10.0.0.1", expires: 0), @domain)

      assert [%SIP.Uri{domain: "10.0.0.2"}] = granted.contacts
      assert [%{contact: %SIP.Uri{domain: "10.0.0.2"}}] = Registrar.bindings(@domain, "alice")

      assert {:unregistered, _} =
               Registrar.save(register("alice", "10.0.0.2", expires: 0), @domain)

      assert Registrar.bindings(@domain, "alice") == []
    end

    test "domains are stored separately" do
      assert {:registered, _} = Registrar.save(register("alice", "10.0.0.9"), "example.com")

      assert {:registered, _} =
               Registrar.save(
                 %{
                   register("alice", "10.0.0.9")
                   | to: %SIP.Uri{userpart: "alice", domain: "other.net"}
                 },
                 "other.net"
               )

      assert length(Registrar.bindings("example.com", "alice")) == 1
      assert length(Registrar.bindings("other.net", "alice")) == 1
      # removing from one leaves the other
      Registrar.save(register("alice", "10.0.0.9", expires: 0), "example.com")
      assert Registrar.bindings("example.com", "alice") == []
      assert length(Registrar.bindings("other.net", "alice")) == 1
    end
  end

  describe "save_authorized/3" do
    defp ctx, do: %SIP.Context{domain: @domain}
    defp aor(user, domain \\ @domain), do: %SIP.Uri{userpart: user, domain: domain}

    test "a matching full AOR saves the binding" do
      assert {:registered, granted} =
               Registrar.save_authorized(
                 ctx(),
                 register("alice", "10.0.0.9"),
                 aor("alice")
               )

      assert granted.aor == "alice"
      assert [%Contact{}] = Registrar.bindings(@domain, "alice")
    end

    test "another user's AOR is refused without changing existing bindings" do
      assert {:registered, _} = Registrar.save(register("bob", "10.0.0.9"), @domain)

      attack = %{
        register("bob", "10.0.0.9")
        | contact: contact_uri("alice", "10.0.0.25", nil)
      }

      assert {:error, {403, "Forbidden"}} =
               Registrar.save_authorized(ctx(), attack, aor("alice"))

      assert [%Contact{contact: %SIP.Uri{userpart: "bob"}}] =
               Registrar.bindings(@domain, "bob")

      assert Registrar.bindings(@domain, "alice") == []
    end

    test "the domain is checked even when the username matches" do
      req = %{register("alice", "10.0.0.9") | to: aor("alice", "evil.example")}

      assert {:error, {403, "Forbidden"}} =
               Registrar.save_authorized(ctx(), req, aor("alice"))

      assert Registrar.bindings(@domain, "alice") == []
    end

    test "a wildcard cannot remove another AOR's bindings" do
      assert {:registered, _} = Registrar.save(register("bob", "10.0.0.9"), @domain)
      attack = %{register("bob", "unused") | contact: :*, expires: 0}

      assert {:error, {403, "Forbidden"}} =
               Registrar.save_authorized(ctx(), attack, aor("alice"))

      assert [_binding] = Registrar.bindings(@domain, "bob")
    end

    test "an absent or invalid authorized AOR fails closed" do
      req = register("alice", "10.0.0.9")

      assert {:error, {403, "Forbidden"}} =
               Registrar.save_authorized(ctx(), req, nil)

      assert {:error, {403, "Forbidden"}} =
               Registrar.save_authorized(ctx(), req, :any)

      assert Registrar.bindings(@domain, "alice") == []
    end

    test "request and authorization must both belong to the context domain" do
      req = %{register("alice", "10.0.0.9") | to: aor("alice", "evil.example")}

      assert {:error, {403, "Forbidden"}} =
               Registrar.save_authorized(ctx(), req, aor("alice", "evil.example"))

      assert Registrar.bindings(@domain, "alice") == []
      assert Registrar.bindings("evil.example", "alice") == []
    end

    test "the GenServer boundary also rejects the legacy sentinel" do
      req = register("alice", "10.0.0.9")

      assert {:error, {403, "Forbidden"}} =
               GenServer.call(Registrar, {:save_authorized, req, @domain, nil, :legacy_save})

      assert Registrar.bindings(@domain, "alice") == []
    end

    test "remaining_ms/2 reads the explicitly authorized AOR" do
      dialog = self()
      assert {:registered, _} = Registrar.save(register("alice", "10.0.0.9"), @domain, dialog)
      assert {:registered, _} = Registrar.save(register("bob", "10.0.0.42"), @domain)
      sip_ctx = %SIP.Context{domain: @domain, dialogpid: dialog}

      assert Registrar.remaining_ms(sip_ctx, aor("alice")) > 0
      assert Registrar.remaining_ms(sip_ctx, aor("bob")) == 0
      assert Registrar.remaining_ms(sip_ctx, aor("alice", "evil.example")) == 0
      assert Registrar.remaining_ms(sip_ctx, aor("", @domain)) == 0
      assert Registrar.remaining_ms(sip_ctx, aor("alice", "")) == 0
      assert Registrar.remaining_ms(%{sip_ctx | domain: ""}, aor("alice")) == 0
      assert Registrar.remaining_ms(sip_ctx, nil) == 0
    end

    test "case and domain aliases fold before the comparison" do
      Kelix.Test.Fixtures.serve_domains("""
      [[domain]]
      name = "#{@domain}"
      aliases = ["alias.example"]
      """)

      req = %{register("Alice", "10.0.0.9") | to: aor("Alice", "ALIAS.EXAMPLE")}

      assert {:registered, _} = Registrar.save_authorized(ctx(), req, aor("alice"))
      assert [_binding] = Registrar.bindings(@domain, "alice")
      assert Registrar.remaining_ms(ctx(), aor("alice", "ALIAS.EXAMPLE")) > 0
    end
  end

  # The rebinding REGISTER captured off a real handset on 2026-07-28: one request
  # carrying the old contact with `;expires=0` and the new one (bearing the RFC 5626
  # `+sip.instance` / `reg-id`) whose lifetime is in the `Expires` header. The store
  # must replace, not wipe.
  describe "a real handset's rebinding REGISTER" do
    @fixture Path.expand("../../elixip2/test/SIP-REGISTER-REBIND.txt", __DIR__)
    @rebind_domain "dev71.dev.ives.fr"

    setup do
      {:ok, raw} = File.read(@fixture)
      {:ok, req} = SIPMsg.parse(raw, fn _c, _m, _l, _li -> nil end)
      [new_contact, old_contact] = req.contact
      %{req: req, new_contact: new_contact, old_contact: old_contact}
    end

    test "on a store already holding the old contact, it swaps one for the other", ctx do
      # seed the binding the handset is about to drop
      seeded = SIP.Uri.set_header_param(ctx.old_contact, "expires", "180")
      assert {:registered, _} = Registrar.save(%{ctx.req | contact: seeded}, @rebind_domain)

      assert [%Contact{contact: %{domain: "172.22.0.2"}}] =
               Registrar.bindings(@rebind_domain, "50815019")

      # now the real rebinding request
      assert {:registered, granted} = Registrar.save(ctx.req, @rebind_domain)
      assert granted.expires == 180

      assert [%Contact{contact: %{domain: "172.21.104.60"}}] =
               Registrar.bindings(@rebind_domain, "50815019")
    end

    test "it is not read as an un-registration on an empty store", ctx do
      assert {:registered, granted} = Registrar.save(ctx.req, @rebind_domain)
      assert granted.expires == 180
      assert [%Contact{}] = Registrar.bindings(@rebind_domain, "50815019")
    end

    test "a refresh that only changes the requested expires replaces the binding", ctx do
      # The key must be the URI, not the URI plus its Contact header parameters:
      # with `;expires=` in the key, every refresh whose lifetime changed added a
      # second binding for the same contact.
      short = SIP.Uri.set_header_param(ctx.old_contact, "expires", "120")
      long = SIP.Uri.set_header_param(ctx.old_contact, "expires", "180")

      assert {:registered, _} = Registrar.save(%{ctx.req | contact: short}, @rebind_domain)
      assert {:registered, _} = Registrar.save(%{ctx.req | contact: long}, @rebind_domain)
      assert [_one] = Registrar.bindings(@rebind_domain, "50815019")
    end

    test "the instance and its capabilities are stored, not just the URI", ctx do
      assert {:registered, _} = Registrar.save(ctx.req, @rebind_domain)
      assert [binding] = Registrar.bindings(@rebind_domain, "50815019")

      assert binding.instance == "<urn:uuid:5da07818-04fe-1240-45af-60189533c4e1>"
      assert binding.reg_id == "1"
      assert binding.methods =~ "INVITE"
    end

    test "the REGISTER's User-Agent, Call-ID and CSeq are stored with the binding", ctx do
      assert {:registered, _} = Registrar.save(ctx.req, @rebind_domain)
      assert [binding] = Registrar.bindings(@rebind_domain, "50815019")

      assert binding.user_agent == "calls sofia-sip/1.13.17"
      assert binding.callid == "1dae1ac7-0503-1240-45af-60189533c4e1"
      assert binding.cseq == 118_060_286
    end

    test "a REGISTER without User-Agent stores none", ctx do
      req = Map.delete(ctx.req, :useragent)
      assert {:registered, _} = Registrar.save(req, @rebind_domain)
      assert [%Contact{user_agent: nil}] = Registrar.bindings(@rebind_domain, "50815019")
    end

    # RFC 5626: the instance names the DEVICE, so the same phone reaching us from a
    # new address replaces its binding. Keying on the URI alone is why the handset
    # has to drop its old contact by hand on every network change.
    test "the same instance from a new address replaces the binding, no hand cleanup", ctx do
      assert {:registered, _} = Registrar.save(ctx.req, @rebind_domain)

      assert [%Contact{contact: %{domain: "172.21.104.60"}}] =
               Registrar.bindings(@rebind_domain, "50815019")

      # the very same device, now behind another address, and NOT dropping anything
      moved = %SIP.Uri{
        ctx.new_contact
        | domain: "192.168.7.7",
          port: 5062
      }

      assert {:registered, _} = Registrar.save(%{ctx.req | contact: moved}, @rebind_domain)

      assert [%Contact{contact: %{domain: "192.168.7.7"}}] =
               Registrar.bindings(@rebind_domain, "50815019")
    end

    test "a different instance at the same address is a distinct binding", ctx do
      other =
        SIP.Uri.set_uri_param(ctx.new_contact, "+sip.instance", ~s("<urn:uuid:deadbeef>"))

      assert {:registered, _} = Registrar.save(ctx.req, @rebind_domain)
      assert {:registered, _} = Registrar.save(%{ctx.req | contact: other}, @rebind_domain)
      assert length(Registrar.bindings(@rebind_domain, "50815019")) == 2
    end

    test "the AOR comes from the raw To header the parser produces", ctx do
      # SIPMsg leaves :to as a string; this is the shape that used to yield 400
      assert is_binary(ctx.req.to)
      assert {:registered, %{aor: "50815019"}} = Registrar.save(ctx.req, @rebind_domain)
    end
  end

  describe "min_expires/1" do
    test "reports the configured bound, so the script can send Min-Expires" do
      assert Registrar.min_expires() == 60
    end

    test "falls back to the default when the store is down" do
      stop_supervised!(Registrar)
      assert Registrar.min_expires() == 60
    end
  end

  describe "per-domain expiry bounds ([domain.registrar])" do
    # domains.toml's [domain.registrar] keys were parsed and validated but read by
    # nobody: the store applied its global bounds to every domain (design §16 #8).
    setup do
      Kelix.Test.Fixtures.serve_domains("""
      [[domain]]
      name = "strict.example.com"

        [domain.registrar]
        script = "registrar.exs"
        min_expires = 120
        default_expires = 600

      [[domain]]
      name = "lax.example.com"

        [domain.registrar]
        script = "registrar.exs"
      """)

      :ok
    end

    test "the domain's min_expires overrides the store-wide one" do
      assert Registrar.min_expires("strict.example.com") == 120
      # no override on this domain → the [module.registrar] value
      assert Registrar.min_expires("lax.example.com") == 60
      # unknown domain → the store-wide value, never a crash
      assert Registrar.min_expires("nope.example.com") == 60
    end

    test "a request under the domain's min_expires is refused there and granted elsewhere" do
      req = fn domain ->
        %{
          register("alice", "10.0.0.9", expires: 100)
          | to: %SIP.Uri{userpart: "alice", domain: domain}
        }
      end

      assert {:error, {423, _}} = Registrar.save(req.("strict.example.com"), "strict.example.com")
      assert {:registered, _} = Registrar.save(req.("lax.example.com"), "lax.example.com")
    end

    test "the domain's default_expires caps what is granted" do
      req = %{
        register("alice", "10.0.0.9", expires: 3600)
        | to: %SIP.Uri{userpart: "alice", domain: "strict.example.com"}
      }

      assert {:registered, granted} = Registrar.save(req, "strict.example.com")
      assert granted.expires == 600
    end
  end

  describe "granted contacts (RFC 3261 §10.3-8)" do
    test "the 200 OK material lists every current binding, not just the refreshed one" do
      assert {:registered, _} = Registrar.save(register("alice", "10.0.0.1"), @domain)
      assert {:registered, granted} = Registrar.save(register("alice", "10.0.0.2"), @domain)

      hosts = Enum.map(granted.contacts, & &1.domain) |> Enum.sort()
      assert hosts == ["10.0.0.1", "10.0.0.2"]
    end

    test "each contact carries its own remaining lifetime" do
      assert {:registered, granted} = Registrar.save(register("alice", "10.0.0.1"), @domain)
      assert [contact] = granted.contacts
      assert {:ok, value} = SIP.Uri.get_uri_param(contact, "expires")
      # 3600 granted, allow a second of clock drift through the GenServer call
      assert String.to_integer(value) in 3599..3600
    end

    test "an un-REGISTER grants no contact at all" do
      assert {:registered, _} = Registrar.save(register("alice", "10.0.0.1"), @domain)

      assert {:unregistered, granted} =
               Registrar.save(register("alice", "10.0.0.1", expires: 0), @domain)

      assert granted.contacts == []
    end
  end

  describe "validate_config/1" do
    test "accepts a known block" do
      assert Registrar.validate_config(%{"max_contacts_per_aor" => 5}) == :ok
    end

    test "rejects an unknown key rather than silently ignoring it" do
      assert {:error, reason} = Registrar.validate_config(%{"max_contact_per_aor" => 5})
      assert reason =~ "max_contact_per_aor"
    end
  end

  describe "lookup/1 — NAT/flow rewrite" do
    test "rewrites the R-URI to the contact with the real received dest + flow" do
      flow = self()

      Registrar.save(
        register("alice", "10.0.0.9", destip: {8, 8, 8, 8}, destport: 6000, flow: flow),
        @domain
      )

      invite = %{method: :INVITE, ruri: %SIP.Uri{userpart: "alice", domain: @domain}}
      assert {:ok, [rewritten]} = Registrar.lookup(invite)
      # R-URI is now the stored Contact...
      assert rewritten.ruri.domain == "10.0.0.9"
      # ...but destination is the REAL received source + flow, not the Contact host
      assert rewritten.ruri.destip == {8, 8, 8, 8}
      assert rewritten.ruri.destport == 6000
      assert rewritten.ruri.tp_pid == flow
    end

    test "returns one rewritten request per contact" do
      Registrar.save(register("alice", "10.0.0.9"), @domain)
      Registrar.save(register("alice", "10.0.0.42"), @domain)

      assert {:ok, reqs} =
               Registrar.lookup(%{
                 method: :INVITE,
                 ruri: %SIP.Uri{userpart: "alice", domain: @domain}
               })

      assert length(reqs) == 2
    end

    test "unknown AOR → :notfound" do
      assert :notfound =
               Registrar.lookup(%{
                 method: :INVITE,
                 ruri: %SIP.Uri{userpart: "ghost", domain: @domain}
               })
    end

    test "the rewritten R-URI carries the flow's transport module, so it can be sent on" do
      # An inbound WSS/TCP/TLS connection: the pid alone is not enough — the
      # Selector needs to know which transport it is (§6.4).
      Registrar.save(register("alice", "10.0.0.9", tp_module: SIP.Transport.WSS), @domain)

      assert {:ok, [rewritten]} =
               Registrar.lookup(%{
                 method: :INVITE,
                 ruri: %SIP.Uri{userpart: "alice", domain: @domain}
               })

      assert rewritten.ruri.tp_module == SIP.Transport.WSS
    end

    test "the Selector sends over that flow as-is — no DNS on the private contact" do
      # A browser behind NAT: nothing can be dialed *toward* it and its contact host
      # is private/unresolvable, so the binding must route onto the connection it
      # registered from. With no `received` (an inbound R-URI carries no destproto),
      # the stamped module is the only thing naming the transport.
      flow = self()

      req =
        register("alice", "192.168.1.42",
          flow: flow,
          tp_module: SIP.Transport.WSS,
          destip: nil,
          destproto: nil
        )

      Registrar.save(req, @domain)

      assert {:ok, [rewritten]} =
               Registrar.lookup(%{
                 method: :INVITE,
                 ruri: %SIP.Uri{userpart: "alice", domain: @domain}
               })

      selected = SIP.Transport.Selector.select_transport(rewritten.ruri)

      assert selected.tp_pid == flow
      assert selected.tp_module == SIP.Transport.WSS
      assert selected.destproto == "WSS"
    end
  end

  describe "targets/2 — B2BUA-shaped lookup" do
    test "returns ready-to-dial URIs stamped with the received dest and the flow" do
      flow = self()

      Registrar.save(
        register("alice", "10.0.0.9", destip: {8, 8, 8, 8}, destport: 6000, flow: flow),
        @domain
      )

      assert {:ok, %Peer{uris: [[uri]]}} = Registrar.targets(@domain, invite("alice"))

      # The contact itself, not a request built around it — that is what a B2BUA
      # peer takes (design §3.2). One group of one: a single contact is a rung
      # of one, which is what makes the shape uniform.
      assert %SIP.Uri{} = uri
      assert uri.domain == "10.0.0.9"
      # …carrying the real source and the connection it registered over, which
      # is what the Selector short-circuits on.
      assert uri.destip == {8, 8, 8, 8}
      assert uri.destport == 6000
      assert uri.tp_pid == flow
    end

    # The peer says WHOSE contacts these are: the leg dialled with it is stamped
    # as that AOR's (DESIGN-PRESENCE.md, "Call occupancy"), in the form the store keys it.
    test "names the AOR the contacts belong to, lower-cased" do
      Registrar.save(register("alice", "10.0.0.9"), @domain)

      assert {:ok, %Peer{aor: aor}} = Registrar.targets(@domain, invite("ALICE"))
      assert aor == %SIP.Uri{scheme: "sip:", userpart: "alice", domain: @domain}
    end

    # Both stated the same preference (none), so they are ONE group: RFC 3261
    # §16.6 rings equal-q contacts together, which is a subscriber's desk phone
    # and softphone ringing at the same time rather than one after the other.
    test "contacts of equal q form a single group, one URI each" do
      Registrar.save(register("alice", "10.0.0.9"), @domain)
      Registrar.save(register("alice", "10.0.0.42"), @domain)

      assert {:ok, %Peer{uris: [group]}} = Registrar.targets(@domain, invite("alice"))
      assert length(group) == 2
      assert Enum.sort(Enum.map(group, & &1.domain)) == ["10.0.0.42", "10.0.0.9"]
    end

    # Registration order is deliberately the reverse of the wanted order, so a
    # passing assertion cannot be explained by insertion order alone.
    test "ordered by descending q — the device that asked for priority comes first" do
      Registrar.save(register("alice", "10.0.0.9", q: 0.3, callid: "c1"), @domain)
      Registrar.save(register("alice", "10.0.0.42", q: 0.9, callid: "c2"), @domain)

      # Two preferences, two groups, tried in that order.
      assert {:ok, %Peer{uris: [[first], [second]]}} = Registrar.targets(@domain, invite("alice"))
      assert first.domain == "10.0.0.42"
      assert second.domain == "10.0.0.9"
    end

    # RFC 3261 §20.10: a device that states no preference is not a device that
    # wants to be called last. The single-contact case — nearly all of them —
    # would otherwise sort below anyone who asked for 0.3.
    test "an absent q ranks top, not bottom" do
      Registrar.save(register("alice", "10.0.0.9", q: 0.3, callid: "c1"), @domain)
      Registrar.save(register("alice", "10.0.0.42", callid: "c2"), @domain)

      assert {:ok, %Peer{uris: [[first] | _]}} = Registrar.targets(@domain, invite("alice"))
      assert first.domain == "10.0.0.42"
    end

    test "an unparsable q is read as absent, not as a failure" do
      Registrar.save(register("alice", "10.0.0.9", q: "high", callid: "c1"), @domain)

      assert {:ok, %Peer{uris: [[uri]]}} = Registrar.targets(@domain, invite("alice"))
      assert uri.domain == "10.0.0.9"
    end

    # Open question §12.6 of the B2BUA design, answered here: save/4 stores the
    # whole Contact URI, so its q parameter survives and targets/2 can order on
    # it. Nothing had to be added to %Contact{}.
    test "the q parameter survives registration" do
      Registrar.save(register("alice", "10.0.0.9", q: 0.7), @domain)

      assert [%Contact{contact: stored}] = Registrar.bindings(@domain, "alice")
      assert SIP.Uri.get_uri_param(stored, "q") == {:ok, "0.7"}
    end

    # …but it does not travel onto the wire. `q` and `expires` describe the
    # BINDING, not the address, and the parser folds header parameters into the
    # URI's — so without dropping them the forwarded INVITE went out to
    # `sip:alice@10.0.0.9;q=0.7;expires=3600`.
    test "binding-only parameters are not carried onto the dialable URI" do
      Registrar.save(register("alice", "10.0.0.9", q: 0.7), @domain)

      assert {:ok, %Peer{uris: [[uri]]}} = Registrar.targets(@domain, invite("alice"))
      assert SIP.Uri.get_uri_param(uri, "q") == {:no_such_param, nil}
      assert SIP.Uri.get_uri_param(uri, "expires") == {:no_such_param, nil}
      # The address itself is untouched.
      assert uri.userpart == "alice"
      assert uri.domain == "10.0.0.9"
    end

    # The one header parameter kept: the device's identity, which a page relay
    # reports the devices it reached by (chat-basic-plan C4). It stays off the
    # Request-URI all the same.
    test "the target keeps +sip.instance, as a header parameter only" do
      req = register("alice", "10.0.0.9", q: 0.7)
      instance = ~s("<urn:uuid:a11ce000-0000-4000-8000-000000000001>")
      req = %{req | contact: SIP.Uri.set_header_param(req.contact, "+sip.instance", instance)}
      Registrar.save(req, @domain)

      assert {:ok, %Peer{uris: [[uri]]}} = Registrar.targets(@domain, invite("alice"))
      assert SIP.Msg.Ops.device_key(uri) == "urn:uuid:a11ce000-0000-4000-8000-000000000001"
      assert uri.hparams == %{"+sip.instance" => instance}
      assert SIP.Uri.serialize_ruri(uri) == {:ok, "sip:alice@10.0.0.9"}
    end

    test "the AOR is matched case-insensitively, like every other lookup" do
      Registrar.save(register("alice", "10.0.0.9"), @domain)

      assert {:ok, %Peer{uris: [[_uri]]}} = Registrar.targets(@domain, invite("ALICE"))
    end

    test "an AOR with no live binding is :notfound (the script answers 480)" do
      assert :notfound = Registrar.targets(@domain, invite("ghost"))
    end

    test "a request naming no AOR is :no_aor (the script answers 400)" do
      assert :no_aor = Registrar.targets(@domain, %{method: :INVITE, ruri: nil})
      assert :no_aor = Registrar.targets(@domain, %{method: :INVITE})
    end

    # The peer comes back ready to hand to b2bua_forward/3 — the script has no
    # policy left to restate. `ruri: :peer` because a registered contact is
    # reached by asking for it by name; `use_srv: false` because it already
    # carries the flow it registered over; `:parallel` because a subscriber's
    # devices of equal preference ring together and the q groups are walked in
    # order (RFC 3261 §16.6).
    test "the peer is ready to dial, with no policy left for the script to add" do
      Registrar.save(register("alice", "10.0.0.9"), @domain)

      assert {:ok, peer} = Registrar.targets(@domain, invite("alice"))
      assert peer.ruri == :peer
      assert peer.use_srv == false
      assert peer.fork == :parallel
      assert peer.provider == nil
    end

    test "a target routes over its registration flow, with no DNS on a private contact" do
      # The end-to-end point of the facade: a browser behind NAT is reachable
      # only over the connection it registered from.
      flow = self()

      Registrar.save(
        register("alice", "192.168.1.42",
          flow: flow,
          tp_module: SIP.Transport.WSS,
          destip: nil,
          destproto: nil
        ),
        @domain
      )

      assert {:ok, %Peer{uris: [[uri]]}} = Registrar.targets(@domain, invite("alice"))
      selected = SIP.Transport.Selector.select_transport(uri)

      assert selected.tp_pid == flow
      assert selected.tp_module == SIP.Transport.WSS
      assert selected.destproto == "WSS"
    end
  end

  # acd-plan item 2: the queue names an AOR, the caller's request names the
  # queue — this lookup takes the AOR alone.
  describe "targets_aor/1 — B2BUA-shaped lookup by AOR, without a request" do
    test "the whole AOR gives the same peer as targets/2 would" do
      Registrar.save(register("alice", "10.0.0.9"), @domain)

      assert {:ok, %Peer{uris: [[uri]], aor: aor} = peer} =
               Registrar.targets_aor("alice@example.com")

      assert uri.domain == "10.0.0.9"
      assert aor == %SIP.Uri{scheme: "sip:", userpart: "alice", domain: @domain}
      assert peer.ruri == :peer
      assert peer.use_srv == false
      assert peer.fork == :parallel
    end

    test "sip: scheme and case are folded away" do
      Registrar.save(register("alice", "10.0.0.9"), @domain)

      assert {:ok, %Peer{aor: %SIP.Uri{userpart: "alice"}}} =
               Registrar.targets_aor("SIP:Alice@Example.COM")
    end

    test "several contacts group by q, as targets/2 does" do
      Registrar.save(register("alice", "10.0.0.9", q: 0.3, callid: "c1"), @domain)
      Registrar.save(register("alice", "10.0.0.42", q: 0.9, callid: "c2"), @domain)

      assert {:ok, %Peer{uris: [[first], [second]]}} = Registrar.targets_aor("alice@example.com")
      assert first.domain == "10.0.0.42"
      assert second.domain == "10.0.0.9"
    end

    test "an AOR with no live binding is :notfound; a malformed one is :no_aor" do
      assert :notfound = Registrar.targets_aor("ghost@example.com")
      assert :no_aor = Registrar.targets_aor("alice")
      assert :no_aor = Registrar.targets_aor("@example.com")
    end
  end

  describe "subscribe_register_event/2" do
    test "delivers registered / unregistered events" do
      uri = %SIP.Uri{userpart: "alice", domain: @domain}
      assert :ok = Registrar.subscribe_register_event(uri, self())

      Registrar.save(register("alice", "10.0.0.9"), @domain)
      assert_receive {:registrar, :registered, "alice@example.com"}

      Registrar.save(register("alice", "10.0.0.9", expires: 0), @domain)
      assert_receive {:registrar, :unregistered, "alice@example.com"}
    end

    test "can subscribe before the AOR exists, and unsubscribe stops events" do
      uri = %SIP.Uri{userpart: "bob", domain: @domain}
      Registrar.subscribe_register_event(uri, self())
      Registrar.unsubscribe_register_event(uri, self())
      Registrar.save(register("bob", "10.0.0.9"), @domain)
      refute_receive {:registrar, :registered, _}, 100
    end
  end

  describe "subscribe_domain_counters/1" do
    # kelescope's live domain list: every AOR
    # change on a domain must push that domain's live count, with no polling —
    # the registrations half of `Kelix.Control.subscribe_domain_counters/1`.
    test "pushes the domain's registration count on every registered/unregistered AOR" do
      assert :ok = Registrar.subscribe_domain_counters(self())

      Registrar.save(register("alice", "10.0.0.9"), @domain)
      assert_receive {:kelix_domain_counter, @domain, :registrations, 1}

      Registrar.save(register("bob", "10.0.0.9"), @domain)
      assert_receive {:kelix_domain_counter, @domain, :registrations, 2}

      Registrar.save(register("alice", "10.0.0.9", expires: 0), @domain)
      assert_receive {:kelix_domain_counter, @domain, :registrations, 1}
    end

    test "unsubscribe_domain_counters/1 stops the pushes" do
      Registrar.subscribe_domain_counters(self())
      assert :ok = Registrar.unsubscribe_domain_counters(self())

      Registrar.save(register("carol", "10.0.0.9"), @domain)
      refute_receive {:kelix_domain_counter, _, _, _}, 100
    end
  end

  describe "subscribe_registrations/2" do
    # kelescope's live registrations panel: every
    # AOR change on a domain must push its full detail, not just a count — the
    # registrations half of `Kelix.Control.subscribe_registrations/2`.
    test "pushes the AOR's detail on register, then :remove on its last unregister" do
      assert :ok = Registrar.subscribe_registrations(@domain, self())

      Registrar.save(register("alice", "10.0.0.9"), @domain)

      assert_receive {:kelix_registrations, @domain,
                      {:upsert, %{domain: @domain, aor: "alice", contacts: [contact]}}}

      assert contact.uri == "sip:alice@10.0.0.9"
      assert contact.source == "UDP 1.2.3.4:5060"

      Registrar.save(register("alice", "10.0.0.9", expires: 0), @domain)
      assert_receive {:kelix_registrations, @domain, {:remove, "alice"}}
    end

    test "is scoped to the subscribed domain only" do
      Registrar.subscribe_registrations(@domain, self())

      Registrar.save(register("carol", "10.0.0.9"), "other.example.net")
      refute_receive {:kelix_registrations, "other.example.net", _}, 100
    end

    test "unsubscribe_registrations/2 stops the pushes" do
      Registrar.subscribe_registrations(@domain, self())
      assert :ok = Registrar.unsubscribe_registrations(@domain, self())

      Registrar.save(register("dave", "10.0.0.9"), @domain)
      refute_receive {:kelix_registrations, _, _}, 100
    end
  end

  describe "auto-invalidation" do
    test "a dropped connected flow (dead dialog) invalidates the binding + emits :disconnected" do
      uri = %SIP.Uri{userpart: "alice", domain: @domain}
      Registrar.subscribe_register_event(uri, self())

      flow = spawn(fn -> Process.sleep(:infinity) end)
      req = register("alice", "10.0.0.9", tp_module: SIP.Transport.WSS)
      Registrar.save(req, @domain, flow)
      assert [_one] = Registrar.bindings(@domain, "alice")

      Process.exit(flow, :kill)
      assert_receive {:registrar, :disconnected, "alice@example.com"}, 1000
      assert Registrar.bindings(@domain, "alice") == []
    end

    # A UDP binding has no connection to lose: it must outlive the dialog that
    # created it and expire on its own. Tying it to the dialog pid made a real
    # handset's registration evaporate the moment that dialog ended early.
    test "a UDP binding survives the death of the dialog that created it" do
      uri = %SIP.Uri{userpart: "dave", domain: @domain}
      Registrar.subscribe_register_event(uri, self())

      dialog = spawn(fn -> Process.sleep(:infinity) end)
      req = register("dave", "10.0.0.9", tp_module: SIP.Transport.UDP)
      Registrar.save(req, @domain, dialog)
      assert [_one] = Registrar.bindings(@domain, "dave")

      Process.exit(dialog, :kill)
      refute_receive {:registrar, :disconnected, "dave@example.com"}, 300
      assert [_still_there] = Registrar.bindings(@domain, "dave")
    end

    # One binding, one session. Two registrar instances were found alive on
    # 2026-08-11 for a single Linphone binding: re-enabling the account
    # re-registers the previous Call-ID *and* opens a new one, both naming the same
    # contact. The store kept one binding and the losing session stayed in
    # `kelictl monitor`, claiming a registration it no longer held.
    test "a binding re-registered by another dialog supersedes the previous session" do
      uri = %SIP.Uri{userpart: "alice", domain: @domain}
      Registrar.subscribe_register_event(uri, self())

      {:ok, d1} = FakeDialog.start(self())
      {:ok, d2} = FakeDialog.start(self())
      req = register("alice", "10.0.0.9", tp_module: SIP.Transport.TCP)

      assert {:registered, _} = Registrar.save(req, @domain, d1)
      assert {:registered, _} = Registrar.save(%{req | callid: "call-2"}, @domain, d2)

      assert_receive {:terminated, ^d1, :superseded}, 1000
      refute_receive {:terminated, ^d2, _}, 200

      # The survivor owns the binding, and the death we just caused must not be
      # read as a disconnection: the AOR is still registered.
      refute_receive {:registrar, :disconnected, _}, 300
      assert [%Contact{dialog_pid: ^d2}] = Registrar.bindings(@domain, "alice")
    end

    # Over UDP nothing would ever notice the stale dialog — no connection to drop —
    # so it would sit out a full registration lifetime. Hence supersession applies
    # whatever the transport, unlike the dialog monitor.
    test "supersession applies over UDP too" do
      {:ok, d1} = FakeDialog.start(self())
      {:ok, d2} = FakeDialog.start(self())
      req = register("erin", "10.0.0.9", tp_module: SIP.Transport.UDP)

      assert {:registered, _} = Registrar.save(req, @domain, d1)
      assert {:registered, _} = Registrar.save(%{req | callid: "call-2"}, @domain, d2)

      assert_receive {:terminated, ^d1, :superseded}, 1000
    end

    test "a refresh from the owning dialog supersedes nothing" do
      {:ok, d1} = FakeDialog.start(self())
      req = register("frank", "10.0.0.9", tp_module: SIP.Transport.TCP)

      assert {:registered, _} = Registrar.save(req, @domain, d1)
      assert {:registered, _} = Registrar.save(req, @domain, d1)

      refute_receive {:terminated, _, _}, 300
      assert [%Contact{dialog_pid: ^d1}] = Registrar.bindings(@domain, "frank")
    end

    # Two devices on one AOR: two contacts, two sessions, neither supplanting the
    # other. Only the dialog that owned THIS contact is superseded.
    test "a second contact for the same AOR leaves the first session alone" do
      {:ok, d1} = FakeDialog.start(self())
      {:ok, d2} = FakeDialog.start(self())

      assert {:registered, _} =
               Registrar.save(
                 register("gina", "10.0.0.9", tp_module: SIP.Transport.TCP),
                 @domain,
                 d1
               )

      assert {:registered, _} =
               Registrar.save(
                 register("gina", "10.0.0.10", callid: "call-2", tp_module: SIP.Transport.TCP),
                 @domain,
                 d2
               )

      refute_receive {:terminated, _, _}, 300
      assert length(Registrar.bindings(@domain, "gina")) == 2
    end

    test "the periodic sweep removes expired bindings + emits :expired" do
      # a dedicated registrar with a low minimum and a fast sweep
      stop_supervised!(Registrar)
      start_supervised!({Registrar, min_expires: 1, sweep_ms: 150})

      uri = %SIP.Uri{userpart: "carol", domain: @domain}
      Registrar.subscribe_register_event(uri, self())
      Registrar.save(register("carol", "10.0.0.9", expires: 1), @domain)
      assert [_one] = Registrar.bindings(@domain, "carol")

      assert_receive {:registrar, :expired, "carol@example.com"}, 2000
      assert Registrar.bindings(@domain, "carol") == []
    end
  end

  # HIGH-01: the AOR lock and the contact cap are the registrar's own defenses,
  # behind AuthDb's verdict. Their refusals name the request's source, like
  # every auth-failure line.
  describe "security incidents" do
    defmodule Sink do
      def take(incident), do: send(:registrar_security_test, {:incident, incident})
    end

    setup do
      prev = Application.get_env(:elixip2, :security_sink)
      Process.register(self(), :registrar_security_test)
      Application.put_env(:elixip2, :security_sink, {Sink, :take})

      on_exit(fn ->
        if prev,
          do: Application.put_env(:elixip2, :security_sink, prev),
          else: Application.delete_env(:elixip2, :security_sink)
      end)

      :ok
    end

    test "an AOR mismatch is one aor_mismatch incident naming the authorized user" do
      assert {:registered, _} = Registrar.save(register("bob", "10.0.0.9"), @domain)

      attack = %{
        register("bob", "10.0.0.9", tp_module: SIP.Transport.TCP)
        | contact: contact_uri("alice", "10.0.0.25", nil)
      }

      assert {:error, {403, "Forbidden"}} =
               Registrar.save_authorized(ctx(), attack, aor("alice"))

      assert_received {:incident,
                       %Elixip.Security.Incident{
                         type: :auth_failure,
                         src: {1, 2, 3, 4},
                         port: 5060,
                         proto: "TCP",
                         method: :REGISTER,
                         realm: @domain,
                         user: "alice",
                         reason: :aor_mismatch
                       }}

      refute_received {:incident, _}
    end

    test "a binding flood past max_contacts is one too_many_contacts incident" do
      wire = [tp_module: SIP.Transport.TCP]

      assert {:registered, _} = Registrar.save(register("alice", "10.0.0.1", wire), @domain)
      assert {:registered, _} = Registrar.save(register("alice", "10.0.0.2", wire), @domain)
      assert {:error, {403, _}} = Registrar.save(register("alice", "10.0.0.3", wire), @domain)

      assert_received {:incident,
                       %Elixip.Security.Incident{
                         type: :auth_failure,
                         src: {1, 2, 3, 4},
                         port: 5060,
                         proto: "TCP",
                         method: :REGISTER,
                         realm: @domain,
                         user: "alice",
                         reason: :too_many_contacts
                       }}

      refute_received {:incident, _}
    end

    test "a plain registration below the cap is not an incident" do
      assert {:registered, _} = Registrar.save(register("dave", "10.0.0.9"), @domain)
      refute_received {:incident, _}
    end
  end
end
