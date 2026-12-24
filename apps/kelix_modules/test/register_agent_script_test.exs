defmodule Kelix.RegisterAgentScriptTest do
  @moduledoc """
  The autologin registrar script, `register-agent.exs` (lot A5 of
  `docs/design/acd-plan.md`): registrar-chat.exs plus the login hooks — driven
  here through a spawned instance with a mock dialog, as
  `registrar_script_test.exs` drives `registrar.exs`:

    REGISTER → 401 challenge → digest re-REGISTER → 200 → the agent is logged in

  with the queue module running and members declared with and without
  `autologin`: the 200 of an autologin member's REGISTER logs it in (register =
  login), an un-REGISTER or a lost registration logs it out, and a member
  without the flag is not logged in by its REGISTER — its login is the SUBSCRIBE
  (`subscribe-agent.exs`).
  """
  use ExUnit.Case, async: false
  import SIP.Test.Wait

  alias Kelix.Mod.Queue
  alias Kelix.Mod.Queue.Agents
  alias Kelix.Mod.{AuthDb, DialogState, Presence, Registrar}

  @domain "example.com"
  @acd_domain "acd.example.com"
  @pass "secret"
  @alice "alice"
  @bob "bob"

  @script Path.expand("../../kelixip/scripts/register-agent.exs", __DIR__)

  defmodule MockDialog do
    use GenServer
    def start_link(test), do: GenServer.start_link(__MODULE__, test)
    def init(test), do: {:ok, test}

    def handle_call({:replyreq, req, code, reason, fields}, _from, test) do
      send(test, {:replied, code, reason, fields, req})
      {:reply, :ok, test}
    end

    def handle_call(_msg, _from, test), do: {:reply, :ok, test}
    def handle_info(_msg, test), do: {:noreply, test}
  end

  setup_all do
    %{scenario: SIP.Scenario.Loader.load_file!(@script)}
  end

  setup do
    Kelix.Test.Fixtures.serve_domains("""
    [[domain]]
    name = "#{@domain}"
    aliases = ["alias.example"]

    [[domain]]
    name = "#{@acd_domain}"
    """)

    previous_auth_cfg = Application.get_env(:kelixip, AuthDb)
    Application.delete_env(:kelixip, AuthDb)

    on_exit(fn ->
      if previous_auth_cfg,
        do: Application.put_env(:kelixip, AuthDb, previous_auth_cfg),
        else: Application.delete_env(:kelixip, AuthDb)
    end)

    # The "subscriber DB": alice and bob of the users' domain resolve to their HA1
    Application.put_env(:kelixip, :authdb_ha1_lookup, fn
      user, @domain when user in [@alice, @bob] ->
        {:ok, SIP.Auth.compute_ha1("MD5", user, @domain, @pass)}

      _user, _realm ->
        :notfound
    end)

    on_exit(fn -> Application.delete_env(:kelixip, :authdb_ha1_lookup) end)

    start_supervised!(Registrar)
    start_supervised!(Presence)
    start_supervised!({DialogState, retry_ms: 20})

    path =
      Path.join(
        System.tmp_dir!(),
        "kelix-register-agent-#{System.unique_integer([:positive])}.json"
      )

    on_exit(fn -> File.rm_rf!(path) end)
    start_supervised!(Queue.child_spec(:queue, %{"queue_file" => path}))

    # The queue and its two members: alice autologin (register = login), declared
    # through her domain's alias to exercise canonicalization; bob the default
    # (login by SUBSCRIBE).
    {:ok, _} =
      Queue.handle_control("create", %{"domain" => @acd_domain, "slug" => "support"})

    {:ok, _} =
      Queue.handle_control("member add", %{
        "domain" => @acd_domain,
        "slug" => "support",
        "aor" => "#{@alice}@alias.example",
        "autologin" => "true"
      })

    {:ok, _} =
      Queue.handle_control("member add", %{
        "domain" => @acd_domain,
        "slug" => "support",
        "aor" => "#{@bob}@#{@domain}"
      })

    :ok
  end

  defp register(user, opts \\ []) do
    domain = Keyword.get(opts, :to_domain, @domain)

    base = %{
      method: :REGISTER,
      to: %SIP.Uri{userpart: user, domain: domain},
      ruri: %SIP.Uri{
        userpart: user,
        domain: domain,
        destip: {1, 2, 3, 4},
        destport: 5060,
        destproto: "UDP"
      },
      contact:
        Keyword.get(opts, :contact, %SIP.Uri{userpart: user, domain: "10.0.0.9", port: 5060}),
      expires: Keyword.get(opts, :expires, 3600),
      callid: Keyword.get(opts, :callid, "reg-#{user}-#{System.unique_integer([:positive])}")
    }

    case Keyword.get(opts, :authorization) do
      nil -> base
      auth -> Map.put(base, :authorization, auth)
    end
  end

  # a qop=auth Authorization computed as a real client would, from the challenge nonce
  defp digest_auth(user, nonce) do
    uri = "sip:#{@domain}"
    ha1 = SIP.Auth.compute_ha1("MD5", user, @domain, @pass)
    cnonce = "0a4f113b"

    response =
      SIP.Auth.compute_auth_response_from_ha1("MD5", nonce, ha1, "REGISTER", uri, %{
        "nc" => "00000001",
        "cnonce" => cnonce,
        "qop" => "auth"
      })

    %{
      "username" => user,
      "realm" => @domain,
      "nonce" => nonce,
      "uri" => uri,
      "response" => response,
      "algorithm" => "MD5",
      "qop" => "auth",
      "nc" => "00000001",
      "cnonce" => cnonce
    }
  end

  defp spawn_agent(module, dialog, user) do
    {pid, _ref} =
      SIP.Scenario.Runner.spawn_uas_instance(module,
        dialog_pid: dialog,
        inbound_request: register(user),
        config_overrides: [domain: @domain]
      )

    on_exit(fn -> send(pid, {:scenario_ctl, :shutdown, :test}) end)
    pid
  end

  # REGISTER without credentials, then with the digest of the challenge: 200.
  defp register_with_auth(pid, dialog, user, opts \\ []) do
    send(pid, {:REGISTER, register(user, opts), nil, dialog})
    assert_receive {:replied, 401, _, fields, _}, 1_000
    auth = digest_auth(user, fields[:wwwauthenticate]["nonce"])
    send(pid, {:REGISTER, register(user, Keyword.put(opts, :authorization, auth)), nil, dialog})
    assert_receive {:replied, 200, "OK", _, _}, 1_000
  end

  defp logged_in?(aor), do: Agents.member(aor) != nil and Agents.member(aor).logged_in

  test "an autologin member declared on an alias is logged in by REGISTER and out by un-REGISTER",
       %{scenario: module} do
    {:ok, dialog} = MockDialog.start_link(self())
    pid = spawn_agent(module, dialog, @alice)
    aor = "#{@alice}@#{@domain}"

    register_with_auth(pid, dialog, @alice)
    # the 200 left the AOR registered: register = login
    assert until!(fn -> logged_in?(aor) end)

    # Expires: 0 — the explicit un-REGISTER: the login goes with the registration
    register_with_auth(pid, dialog, @alice, expires: 0)
    assert until!(fn -> Agents.member(aor) != nil and not logged_in?(aor) end)
  end

  test "a lost registration logs the autologin member out", %{scenario: module} do
    {:ok, dialog} = MockDialog.start_link(self())
    pid = spawn_agent(module, dialog, @alice)
    aor = "#{@alice}@#{@domain}"

    register_with_auth(pid, dialog, @alice)
    assert until!(fn -> logged_in?(aor) end)

    # the connection the agent registered over dropped
    send(pid, {:dialog_terminated, dialog, :transport_down})
    assert until!(fn -> Agents.member(aor) != nil and not logged_in?(aor) end)
  end

  test "a registration that lapses — no refresh before the expiry — logs the autologin member out",
       %{scenario: module} do
    {:ok, dialog} = MockDialog.start_link(self())
    pid = spawn_agent(module, dialog, @alice)
    aor = "#{@alice}@#{@domain}"

    register_with_auth(pid, dialog, @alice)
    assert until!(fn -> logged_in?(aor) end)

    # the registrar's :registerexpire fired: the dialog ends :normal, no refresh came
    send(pid, {:dialog_terminated, dialog, :normal})
    assert until!(fn -> Agents.member(aor) != nil and not logged_in?(aor) end)
  end

  test "alias REGISTER and canonical un-REGISTER operate on the same queue member", %{
    scenario: module
  } do
    {:ok, dialog} = MockDialog.start_link(self())
    pid = spawn_agent(module, dialog, @alice)
    aor = "#{@alice}@#{@domain}"

    register_with_auth(pid, dialog, @alice, to_domain: "alias.example")
    assert until!(fn -> logged_in?(aor) end)
    register_with_auth(pid, dialog, @alice, expires: 0)
    assert until!(fn -> Agents.member(aor) != nil and not logged_in?(aor) end)
  end

  test "canonical REGISTER and alias un-REGISTER operate on the same queue member", %{
    scenario: module
  } do
    {:ok, dialog} = MockDialog.start_link(self())
    pid = spawn_agent(module, dialog, @alice)
    aor = "#{@alice}@#{@domain}"

    register_with_auth(pid, dialog, @alice)
    assert until!(fn -> logged_in?(aor) end)
    register_with_auth(pid, dialog, @alice, to_domain: "alias.example", expires: 0)
    assert until!(fn -> Agents.member(aor) != nil and not logged_in?(aor) end)
  end

  for policy <- ["warn", "off"] do
    test "#{policy} refuses to register or log in an AOR not proven by the digest", %{
      scenario: module
    } do
      AuthDb.configure(%{
        "database" => "d",
        "username" => "u",
        "identity_check" => unquote(policy)
      })

      {:ok, dialog} = MockDialog.start_link(self())
      pid = spawn_agent(module, dialog, @alice)
      aor = "#{@alice}@#{@domain}"
      attack = register(@alice)

      send(pid, {:REGISTER, attack, nil, dialog})
      assert_receive {:replied, 401, _, fields, _}, 1_000
      auth = digest_auth(@bob, fields[:wwwauthenticate]["nonce"])
      send(pid, {:REGISTER, Map.put(attack, :authorization, auth), nil, dialog})

      assert_receive {:replied, 403, "Forbidden", _, _}, 1_000
      assert Registrar.bindings(@domain, @alice) == []
      assert Agents.member(aor).logged_in == false
    end
  end

  for policy <- ["warn", "off"] do
    test "#{policy} does not allow AOR hopping within an authenticated dialog", %{
      scenario: module
    } do
      AuthDb.configure(%{
        "database" => "d",
        "username" => "u",
        "identity_check" => unquote(policy)
      })

      {:ok, dialog} = MockDialog.start_link(self())
      pid = spawn_agent(module, dialog, @alice)
      alice_aor = "#{@alice}@#{@domain}"
      bob_aor = "#{@bob}@#{@domain}"

      register_with_auth(pid, dialog, @alice)
      assert until!(fn -> logged_in?(alice_aor) end)

      attack = register(@bob)
      send(pid, {:REGISTER, attack, nil, dialog})
      assert_receive {:replied, 401, _, fields, _}, 1_000
      auth = digest_auth(@bob, fields[:wwwauthenticate]["nonce"])
      send(pid, {:REGISTER, Map.put(attack, :authorization, auth), nil, dialog})

      assert_receive {:replied, 403, "Forbidden", _, _}, 1_000
      assert logged_in?(alice_aor)
      assert Agents.member(bob_aor).logged_in == false
      assert [_binding] = Registrar.bindings(@domain, @alice)
      assert Registrar.bindings(@domain, @bob) == []
    end
  end

  for policy <- ["warn", "off"] do
    test "#{policy} cannot reuse Alice's Queue proof with Bob's digest", %{scenario: module} do
      policy = unquote(policy)

      AuthDb.configure(%{
        "database" => "d",
        "username" => "u",
        "identity_check" => policy
      })

      {:ok, dialog} = MockDialog.start_link(self())
      pid = spawn_agent(module, dialog, @alice)
      alice_aor = "#{@alice}@#{@domain}"

      register_with_auth(pid, dialog, @alice)
      assert until!(fn -> logged_in?(alice_aor) end)
      assert [original] = Registrar.bindings(@domain, @alice)

      attacks = [
        register(@alice),
        register(@alice,
          contact: %SIP.Uri{userpart: @bob, domain: "10.0.0.66", port: 5060}
        ),
        register(@alice, expires: 0),
        register(@alice, expires: 0, contact: :*)
      ]

      Enum.each(attacks, fn attack ->
        send(pid, {:REGISTER, attack, nil, dialog})
        assert_receive {:replied, 401, _, fields, _}, 1_000
        auth = digest_auth(@bob, fields[:wwwauthenticate]["nonce"])
        send(pid, {:REGISTER, Map.put(attack, :authorization, auth), nil, dialog})

        assert_receive {:replied, 403, "Forbidden", _, _}, 1_000
        assert logged_in?(alice_aor)
        assert [current] = Registrar.bindings(@domain, @alice)
        assert current.contact == original.contact
        assert current.expires_at == original.expires_at
      end)

      # The refused requests did not replace Alice's proof: termination still
      # logs out Alice, rather than Bob or nobody.
      send(pid, {:dialog_terminated, dialog, :transport_down})
      assert until!(fn -> Agents.member(alice_aor) != nil and not logged_in?(alice_aor) end)
    end
  end

  test "an unauthenticated dialog cannot log out another AOR", %{scenario: module} do
    {:ok, dialog} = MockDialog.start_link(self())
    pid = spawn_agent(module, dialog, @alice)
    aor = "#{@alice}@#{@domain}"

    register_with_auth(pid, dialog, @alice)
    assert until!(fn -> logged_in?(aor) end)

    # A different dialog claims Alice's AOR but never authenticates. Terminating
    # it must not run agent_logout for the AOR written in its untrusted To header.
    {:ok, attacker_dialog} = MockDialog.start_link(self())
    attacker = spawn_agent(module, attacker_dialog, @bob)
    send(attacker, {:REGISTER, register(@alice), nil, attacker_dialog})
    assert_receive {:replied, 401, _, _, _}, 1_000
    send(attacker, {:dialog_terminated, attacker_dialog, :transport_down})

    Process.sleep(200)
    assert logged_in?(aor)
    assert [_binding] = Registrar.bindings(@domain, @alice)
  end

  test "a member without the flag is not logged in by its REGISTER", %{scenario: module} do
    {:ok, dialog} = MockDialog.start_link(self())
    pid = spawn_agent(module, dialog, @bob)
    aor = "#{@bob}@#{@domain}"

    register_with_auth(pid, dialog, @bob)
    assert until!(fn -> Agents.member(aor) != nil end)

    # the 200 was served and the row exists; the login is not the REGISTER's
    # (give a wrongly-placed login the time to land, then say it did not)
    Process.sleep(200)
    assert Agents.member(aor).logged_in == false
  end
end
