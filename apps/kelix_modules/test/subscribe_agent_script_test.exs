defmodule Kelix.SubscribeAgentScriptTest do
  @moduledoc """
  The SUBSCRIBE login scenario, `subscribe-agent.exs` (lot A5 of
  `docs/design/acd-plan.md`): driven through a spawned instance with a mock
  dialog, as `presence_script_test.exs` drives `presence-subscribe.exs`:

    SUBSCRIBE sip:support@acd.example.com From: <sip:bob@example.com>
      → 401 on the realm of the agent's OWN domain (example.com, not acd.example.com)
      → digest re-SUBSCRIBE → 200 + NOTIFY → the member is logged in

  and the end of the subscription (`:subscription_terminated` — `Expires: 0`,
  expiry, a dead flow) logs it out. A subscriber who is not a member is refused
  403, and so is a member declared `autologin` — its login is its REGISTER.
  """
  use ExUnit.Case, async: false
  import SIP.Test.Wait

  alias Kelix.Mod.Queue
  alias Kelix.Mod.Queue.Agents
  alias Kelix.Mod.{DialogState, Presence, Registrar}

  @domain "example.com"
  @acd_domain "acd.example.com"
  @pass "secret"
  @package "presence"

  @script Path.expand("../../kelixip/scripts/subscribe-agent.exs", __DIR__)

  # The dialog, as far as a notifier script uses it: it answers requests, sends
  # NOTIFYs, and holds the subscription (the MockDialog of presence_script_test).
  defmodule MockDialog do
    use GenServer
    def start_link(test), do: GenServer.start_link(__MODULE__, test)
    def init(test), do: {:ok, test}

    def handle_call({:replyreq, req, code, reason, fields}, _from, test) do
      send(test, {:replied, code, reason, fields, req})
      {:reply, :ok, test}
    end

    def handle_call({:set_subscription, sub}, _from, test) do
      sub = %SIP.Subscription{sub | callid: "call-1", to_tag: "totag", from_tag: "fromtag"}
      send(test, {:subscription, sub})
      {:reply, {:ok, sub}, test}
    end

    def handle_call({:send_notify, body, content_type}, _from, test) do
      send(test, {:notified, body, content_type})
      {:reply, :ok, test}
    end

    def handle_call({:end_subscription, reason}, _from, test) do
      send(test, {:subscription_ended, reason})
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

    [[domain]]
    name = "#{@acd_domain}"

      [[domain.presence]]
      event-package = "#{@package}"
      subscribe     = "subscribe-agent.exs"
    """)

    SIP.EventPackage.register_builtins()

    # The "subscriber DB": alice, bob and carol of the users' domain resolve to
    # their HA1 — the realm asked is the agent's own domain, not the ACD's.
    Application.put_env(:kelixip, :authdb_ha1_lookup, fn
      user, @domain when user in ["alice", "bob", "carol"] ->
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
        "kelix-subscribe-agent-#{System.unique_integer([:positive])}.json"
      )

    on_exit(fn -> File.rm_rf!(path) end)
    start_supervised!(Queue.child_spec(:queue, %{"queue_file" => path}))

    {:ok, _} =
      Queue.handle_control("queue.create", %{"domain" => @acd_domain, "slug" => "support"})

    # alice: autologin (her login is her REGISTER); bob: the default, login by
    # SUBSCRIBE. carol is provisioned but no member of any queue.
    {:ok, _} =
      Queue.handle_control("member.add", %{
        "domain" => @acd_domain,
        "slug" => "support",
        "aor" => "alice@#{@domain}",
        "autologin" => "true"
      })

    {:ok, _} =
      Queue.handle_control("member.add", %{
        "domain" => @acd_domain,
        "slug" => "support",
        "aor" => "bob@#{@domain}"
      })

    :ok
  end

  # The SUBSCRIBE a terminal sends when the queue is added to its contacts.
  defp subscribe(user, opts \\ []) do
    %{
      method: :SUBSCRIBE,
      from: %SIP.Uri{userpart: user, domain: @domain},
      to: %SIP.Uri{userpart: "support", domain: @acd_domain},
      ruri: %SIP.Uri{userpart: "support", domain: @acd_domain},
      event: @package,
      expires: Keyword.get(opts, :expires, 3600),
      callid: "call-#{user}-#{System.unique_integer([:positive])}"
    }
  end

  defp digest_auth(user, nonce) do
    uri = "sip:support@#{@acd_domain}"
    ha1 = SIP.Auth.compute_ha1("MD5", user, @domain, @pass)
    cnonce = "0a4f113b"

    response =
      SIP.Auth.compute_auth_response_from_ha1("MD5", nonce, ha1, "SUBSCRIBE", uri, %{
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

  defp spawn_instance(module, dialog, req) do
    {pid, _ref} =
      SIP.Scenario.Runner.spawn_uas_instance(module,
        dialog_pid: dialog,
        inbound_request: req,
        config_overrides: [domain: @acd_domain, event_package: @package]
      )

    on_exit(fn -> send(pid, {:scenario_ctl, :shutdown, :test}) end)
    pid
  end

  defp logged_in?(aor), do: Agents.member(aor) != nil and Agents.member(aor).logged_in

  test "a member subscribes: challenged on its OWN domain, logged in, NOTIFY carries the queue's presence",
       %{scenario: module} do
    {:ok, dialog} = MockDialog.start_link(self())
    pid = spawn_instance(module, dialog, subscribe("bob"))
    aor = "bob@#{@domain}"

    send(pid, {:SUBSCRIBE, subscribe("bob"), nil, dialog})
    assert_receive {:replied, 401, "Unauthorized", fields, _}, 1_000

    # the realm is the agent's own domain, not the ACD domain the SUBSCRIBE is
    # addressed to
    assert fields[:wwwauthenticate]["realm"] == @domain

    nonce = fields[:wwwauthenticate]["nonce"]
    req = subscribe("bob")
    authenticated = Map.put(req, :authorization, digest_auth("bob", nonce))
    send(pid, {:SUBSCRIBE, authenticated, nil, dialog})

    assert_receive {:replied, 200, "OK", _, _}, 1_000
    # the login went in with the accepted subscription
    assert until!(fn -> logged_in?(aor) end)
    # the queue states its presence: the NOTIFY carries open
    assert_receive {:notified, body, "application/pidf+xml"}, 1_000
    assert body =~ "open"

    # the subscription ends (expiry, un-SUBSCRIBE, dead flow — one event): the
    # login goes with it
    send(pid, {:subscription_terminated, make_ref(), :expired})
    assert until!(fn -> Agents.member(aor) != nil and not logged_in?(aor) end)
  end

  test "a subscriber who is not a member is refused 403", %{scenario: module} do
    {:ok, dialog} = MockDialog.start_link(self())
    pid = spawn_instance(module, dialog, subscribe("carol"))

    req = subscribe("carol")
    send(pid, {:SUBSCRIBE, req, nil, dialog})
    assert_receive {:replied, 401, _, fields, _}, 1_000

    authenticated =
      Map.put(req, :authorization, digest_auth("carol", fields[:wwwauthenticate]["nonce"]))

    send(pid, {:SUBSCRIBE, authenticated, nil, dialog})

    assert_receive {:replied, 403, "Forbidden", _, _}, 1_000
    assert Agents.member("carol@#{@domain}") == nil
  end

  test "an identity carried by P-Asserted-Identity alone is not accepted", %{scenario: module} do
    {:ok, dialog} = MockDialog.start_link(self())
    # carol's SUBSCRIBE claims to be bob through P-Asserted-Identity only — no
    # digest: the claim is not trusted, the request is challenged
    pid =
      spawn_instance(
        module,
        dialog,
        subscribe("carol") |> Map.put("P-Asserted-Identity", "<sip:bob@#{@domain}>")
      )

    req =
      subscribe("carol") |> Map.put("P-Asserted-Identity", "<sip:bob@#{@domain}>")

    send(pid, {:SUBSCRIBE, req, nil, dialog})
    assert_receive {:replied, 401, _, fields, _}, 1_000
    assert fields[:wwwauthenticate]["realm"] == @domain
    assert Agents.member("bob@#{@domain}") != nil and not logged_in?("bob@#{@domain}")

    # and when carol does authenticate, the AOR logged in is carol's — the one
    # the digest proved — never the asserted one (carol is no member: 403, and
    # bob is still not logged in)
    authenticated =
      Map.put(req, :authorization, digest_auth("carol", fields[:wwwauthenticate]["nonce"]))

    send(pid, {:SUBSCRIBE, authenticated, nil, dialog})
    assert_receive {:replied, 403, "Forbidden", _, _}, 1_000
    assert Agents.member("carol@#{@domain}") == nil
    assert not logged_in?("bob@#{@domain}")
  end

  test "a member declared autologin is refused a SUBSCRIBE: its login is its REGISTER", %{
    scenario: module
  } do
    {:ok, dialog} = MockDialog.start_link(self())
    pid = spawn_instance(module, dialog, subscribe("alice"))

    req = subscribe("alice")
    send(pid, {:SUBSCRIBE, req, nil, dialog})
    assert_receive {:replied, 401, _, fields, _}, 1_000

    authenticated =
      Map.put(req, :authorization, digest_auth("alice", fields[:wwwauthenticate]["nonce"]))

    send(pid, {:SUBSCRIBE, authenticated, nil, dialog})

    assert_receive {:replied, 403, "Forbidden", _, _}, 1_000
    assert Agents.member("alice@#{@domain}").logged_in == false
  end
end
