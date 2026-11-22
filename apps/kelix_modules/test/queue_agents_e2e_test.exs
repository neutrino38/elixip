defmodule Kelix.Mod.Queue.AgentsEndToEndTest do
  @moduledoc """
  The agents table, end to end (lot A3 of `docs/design/acd-plan.md`): a member of
  a declared queue goes `absent → available → ringing → on_call → available`
  through a **real registration** and a **real call** — the model is
  `dialog_state_e2e_test.exs`: a real INVITE from Alice, routed by the kelixip
  router to `direct-call-with-auth.exs`, relayed to Bob's registered contact,
  both legs stamped — and the queue object is declared through the control
  surface, so the service's sync into the agents table is exercised too.

  The suite runs on domains of its own: other suites leave stamped dialogs
  alive, and `Kelix.Mod.DialogState` reads every stamped dialog there is.
  """
  use ExUnit.Case, async: false
  import SIP.Test.Wait

  alias Kelix.Mod.{DialogState, Presence, Queue, Registrar}
  alias Kelix.Mod.Queue.Agents
  alias SIP.Test.Peers.Manual
  alias SIP.Test.Transport.Mockup

  @domain "agents-e2e.example"
  @acd_domain "acd.agents-e2e.example"
  @password "secret"
  @bob "bob@#{@domain}"

  @script Path.expand("../../kelixip/scripts/direct-call-with-auth.exs", __DIR__)
  @registrar_script Path.expand("../../kelixip/scripts/registrar-presence.exs", __DIR__)

  setup do
    Kelix.Test.Fixtures.serve_domains("""
    [[domain]]
    name = "#{@domain}"

      [domain.registrar]
      script = "#{@registrar_script}"

      [[domain.call]]
      default = true
      script = "#{@script}"

      [[domain.presence]]
      event-package = "presence"
      subscribe = "presence-subscribe.exs"

    [[domain]]
    name = "#{@acd_domain}"
    """)

    Application.put_env(:kelixip, :authdb_ha1_lookup, fn
      user, @domain when user in ["alice", "bob"] ->
        {:ok, SIP.Auth.compute_ha1("MD5", user, @domain, @password)}

      _user, _realm ->
        :notfound
    end)

    on_exit(fn -> Application.delete_env(:kelixip, :authdb_ha1_lookup) end)

    start_supervised!(Registrar)
    start_supervised!(Presence)
    start_supervised!({DialogState, retry_ms: 20})

    path =
      Path.join(System.tmp_dir!(), "kelix-agents-e2e-#{System.unique_integer([:positive])}.json")

    on_exit(fn -> File.rm_rf!(path) end)
    start_supervised!(Queue.child_spec(:queue, %{"queue_file" => path}))

    # What the script's load-time contract checks (`uses_modules`): the modules
    # a node configured with them would have registered.
    Kelix.Test.Fixtures.with_module("registrar", Registrar)
    Kelix.Test.Fixtures.with_module("auth_db", Kelix.Mod.AuthDb)

    # The queue and its member, declared as an operator would: the service hands
    # the member to the agents table on each change.
    {:ok, _} =
      Queue.handle_control("queue.create", %{"domain" => @acd_domain, "slug" => "support"})

    {:ok, _} =
      Queue.handle_control("member.add", %{
        "domain" => @acd_domain,
        "slug" => "support",
        "aor" => @bob
      })

    :ok
  end

  # ── the two handsets ─────────────────────────────────────────────────────────

  defp handset(user, instance) do
    %SIP.Uri{userpart: user, domain: "10.0.0.#{byte_size(instance)}", port: 5060}
    |> SIP.Uri.set_uri_param("unittest", instance)
  end

  defp peer!(uri) do
    tp = SIP.Transport.Selector.select_transport(uri).tp_pid
    :ok = Mockup.set_peer(tp, Manual)
    :ok = Mockup.attach_probe(tp)
    tp
  end

  # Bob's phone registered, and reported so, as registrar-presence.exs does.
  defp register_bob(instance) do
    req = %{
      method: :REGISTER,
      to: %SIP.Uri{userpart: "bob", domain: @domain},
      ruri: %SIP.Uri{userpart: "bob", domain: @domain},
      contact: handset("bob", instance),
      expires: 3600,
      callid: "reg-" <> instance
    }

    {:registered, _} = Registrar.save(req, @domain)
    :ok = Presence.registration_changed(@domain, "bob")
    peer!(handset("bob", instance))
  end

  # Alice's INVITE as it comes off the wire, on her own transport.
  defp invite(instance, callid, cseq, auth \\ nil) do
    branch = SIP.Msg.Ops.generate_branch_value()

    ruri =
      %SIP.Uri{scheme: "sip:", userpart: "bob", domain: @domain}
      |> SIP.Uri.set_uri_param("unittest", instance)
      |> SIP.Transport.Selector.select_transport()

    req = %{
      "Max-Forwards" => "70",
      method: :INVITE,
      ruri: ruri,
      from: %SIP.Uri{
        scheme: "sip:",
        userpart: "alice",
        domain: @domain,
        hparams: %{"tag" => "alice-" <> callid}
      },
      to: %SIP.Uri{scheme: "sip:", userpart: "bob", domain: @domain},
      contact: handset("alice", instance),
      callid: callid,
      cseq: [cseq, :INVITE],
      transid: branch,
      via: ["SIP/2.0/UDP 10.0.0.1:5060;branch=#{branch}"],
      useragent: "alice-test",
      contentlength: 0
    }

    if auth, do: Map.put(req, :proxyauthorization, auth), else: req
  end

  defp credentials(challenge) do
    uri = "sip:bob@#{@domain}"
    ha1 = SIP.Auth.compute_ha1("MD5", "alice", @domain, @password)
    params = %{"nc" => "00000001", "cnonce" => "0a4f113b", "qop" => "auth"}

    %{
      :authproc => "Digest",
      "username" => "alice",
      "realm" => challenge["realm"],
      "nonce" => challenge["nonce"],
      "uri" => uri,
      "response" =>
        SIP.Auth.compute_auth_response_from_ha1(
          "MD5",
          challenge["nonce"],
          ha1,
          "INVITE",
          uri,
          params
        ),
      "algorithm" => "MD5",
      "qop" => "auth",
      "nc" => "00000001",
      "cnonce" => "0a4f113b"
    }
  end

  defp alice_calls(alice_tp, instance, callid) do
    Mockup.inject(alice_tp, invite(instance, callid, 1))
    assert_receive {:sip_mockup, {:response_sent, 407, rsp}}, 5_000
    challenge = rsp.proxyauthenticate
    authenticated = invite(instance, callid, 2, credentials(challenge))
    Mockup.inject(alice_tp, authenticated)
    assert_receive {:sip_mockup, {:request_sent, :INVITE, _fwd}}, 5_000
    authenticated
  end

  defp ack(ok) do
    branch = SIP.Msg.Ops.generate_branch_value()
    [cseq, _] = ok.cseq

    %{
      "Max-Forwards" => "70",
      method: :ACK,
      ruri: ok.contact || ok.to,
      from: ok.from,
      to: ok.to,
      callid: ok.callid,
      cseq: [cseq, :ACK],
      transid: branch,
      via: ["SIP/2.0/UDP 10.0.0.1:5060;branch=#{branch}"],
      contentlength: 0
    }
  end

  # A publication of Bob's own presence, as his terminal's PUBLISH would be.
  @flow %{received: {:udp, {10, 0, 0, 9}, 5060}, tp_pid: self(), tp_module: SIP.Transport.Mockup}

  defp publish_bob(opts \\ []) do
    doc =
      SIP.Presence.Doc.new("sip:bob@#{@domain}", Keyword.get(opts, :status, :open),
        activity: Keyword.get(opts, :activity)
      )

    pub =
      %SIP.Publication{
        username: "bob",
        domain: @domain,
        event: "presence",
        operation: :initial,
        content_type: "application/pidf+xml",
        body: "<presence/>",
        doc: doc,
        sender: "sip:bob@#{@domain}",
        flow: @flow
      }
      |> SIP.Publication.grant(3600)

    Presence.publish(@domain, pub)
  end

  # ── the proves of the lot ────────────────────────────────────────────────────

  test "absent → available → ringing → on_call → available, through a real registration and a real call" do
    # declared, not yet registered: absent
    assert Agents.member(@bob) != nil
    assert Agents.state(@bob) == :absent

    alice_tp = peer!(handset("alice", "qa-a1"))
    bob_tp = register_bob("qa-b1")

    # the registration opened the presence: logged_out until the login (lot A5)
    assert until!(fn -> Agents.state(@bob) == :logged_out end)
    assert Agents.member(@bob).present == true

    assert :ok = Agents.login(@bob)
    assert until!(fn -> Agents.state(@bob) == :available end)

    alice_calls(alice_tp, "qa-a1", "qa-call-1")

    # Bob rings
    Manual.simulate(bob_tp, 180, 0)
    assert until!(fn -> Agents.state(@bob) == :ringing end)

    # Bob answers
    Manual.simulate(bob_tp, 200, 0)
    assert_receive {:sip_mockup, {:response_sent, 200, ok}}, 5_000
    Mockup.inject(alice_tp, ack(ok))
    assert until!(fn -> Agents.state(@bob) == :on_call end)

    # Bob hangs up: back to available
    Manual.hangup(bob_tp)
    assert until!(fn -> Agents.state(@bob) == :available end)
    assert Agents.member(@bob).dialogs == %{}
  end

  test "a member who publishes away is paused, and available again when it publishes plain open" do
    register_bob("qa-b2")
    assert :ok = Agents.login(@bob)
    assert until!(fn -> Agents.state(@bob) == :available end)

    assert {:ok, _, _} = publish_bob(activity: :away)
    assert until!(fn -> Agents.state(@bob) == :paused end)
    assert Agents.member(@bob).paused == true

    assert {:ok, _, _} = publish_bob()
    assert until!(fn -> Agents.state(@bob) == :available end)
    assert Agents.member(@bob).paused == false
  end
end
