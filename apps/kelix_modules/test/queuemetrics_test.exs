defmodule Kelix.Mod.QueuemetricsTest do
  @moduledoc """
  The module end to end — the proves of lots Q1, Q2 and Q3 of
  `docs/design/acd-queuemetric.md`, with the real queue module and a recording
  sink in place of QueueMetrics:

    * Q2 — a simulated call produces ENTERQUEUE → CONNECT → COMPLETEAGENT (in
      order, with Call-ID, queue, agent, caller and timestamps), a ring-out
      produces RINGNOANSWER, an abandon produces ABANDON;
    * Q3 — a login produces AGENTLOGIN, a logout AGENTLOGOFF, an autopause
      PAUSE with its code and its lifting UNPAUSE, and an external agent is
      exported with his FULL AOR;
    * Q1 — `validate_config/1` refuses a block without url/user/password or
      with an unknown key, and `kelictl queuemetrics status` renders the
      outbox and exporter state.
  """
  use ExUnit.Case, async: false

  import SIP.Test.Wait

  alias Kelix.Mod.{DialogState, Presence, Queue, Registrar}
  alias Kelix.Mod.Queue.Agents
  alias Kelix.Mod.Queuemetrics

  @domain "qm.example"
  @acd_domain "acd.qm.example"
  @partner "partner.net"
  @support {@acd_domain, "support"}

  # The recording sink: every pushed line goes to the test process.
  defmodule RecordingSink do
    @behaviour Kelix.Mod.Queuemetrics.Sink

    @impl Kelix.Mod.Queuemetrics.Sink
    def init(config), do: {:ok, %{test: Map.fetch!(config, :test_pid)}}

    @impl Kelix.Mod.Queuemetrics.Sink
    def push(line, state) do
      send(state.test, {:qm_pushed, line})
      {:ok, state}
    end
  end

  setup do
    Kelix.Test.Fixtures.serve_domains("""
    [[domain]]
    name = "#{@domain}"

    [[domain]]
    name = "#{@acd_domain}"
    """)

    start_supervised!(Registrar)
    start_supervised!(Presence)
    start_supervised!({DialogState, retry_ms: 20})

    path = Path.join(System.tmp_dir!(), "kelix-qm-#{System.unique_integer([:positive])}.json")
    on_exit(fn -> File.rm_rf!(path) end)
    start_supervised!(Queue.child_spec(:queue, %{"queue_file" => path, "poll_ms" => 50}))

    start_supervised!(
      Queuemetrics.child_spec(:queuemetrics, %{
        "url" => "https://qm.example.com/queuemetrics",
        "user" => "robot",
        "password" => "secret",
        "sink" => "Elixir.Kelix.Mod.QueuemetricsTest.RecordingSink",
        "idle_ms" => 20,
        "retry_ms" => 20,
        test_pid: self()
      })
    )

    :ok
  end

  # ── helpers (the distribution test's, unchanged) ────────────────────────────

  defp aor(user), do: "#{user}@#{@domain}"

  defp handset(user) do
    %SIP.Uri{userpart: user, domain: "10.0.0.1", port: 5060}
    |> SIP.Uri.set_uri_param("unittest", user)
  end

  defp register(user) do
    req = %{
      method: :REGISTER,
      to: %SIP.Uri{userpart: user, domain: @domain},
      ruri: %SIP.Uri{userpart: user, domain: @domain},
      contact: handset(user),
      expires: 3600,
      callid: "reg-#{user}-#{System.unique_integer([:positive])}"
    }

    {:registered, _} = Registrar.save(req, @domain)
    :ok = Presence.registration_changed(@domain, user)
  end

  @flow %{received: {:udp, {10, 0, 0, 9}, 5060}, tp_pid: self(), tp_module: SIP.Transport.Mockup}

  defp publish(user) do
    doc = SIP.Presence.Doc.new("sip:#{user}@#{@domain}", :open)

    pub =
      %SIP.Publication{
        username: user,
        domain: @domain,
        event: "presence",
        operation: :initial,
        content_type: "application/pidf+xml",
        body: "<presence/>",
        doc: doc,
        sender: "sip:#{user}@#{@domain}",
        flow: @flow
      }
      |> SIP.Publication.grant(3600)

    {:ok, _, _} = Presence.publish(@domain, pub)
  end

  defp agent(user) do
    register(user)
    publish(user)
    assert :ok = Agents.login(aor(user))
    assert until!(fn -> Agents.state(aor(user)) == :available end), "#{user} available"
    :ok
  end

  defp create(slug, extra \\ %{}) do
    {:ok, _} =
      Queue.handle_control(
        "create",
        Map.merge(%{"domain" => @acd_domain, "slug" => slug}, extra)
      )
  end

  defp add_member(key, aor, extra \\ %{}) do
    {_domain, slug} = key

    {:ok, _} =
      Queue.handle_control(
        "member add",
        Map.merge(%{"domain" => @acd_domain, "slug" => slug, "aor" => aor}, extra)
      )

    assert until!(fn -> Agents.member(aor) != nil end)
    :ok
  end

  defp ended(key, call, outcome), do: Queue.attempt_ended(key, call, outcome)

  # A caller process of its own: the queue server monitors it, so killing it
  # is what ends the call (the scenario process's death, in real life).
  defp caller(call, callid) do
    test = self()

    spawn(fn ->
      result = Queue.next_target(@support, call, %{method: :INVITE, callid: callid})
      send(test, {:next_result, result})
      Process.sleep(:infinity)
    end)
  end

  # ── Q1 — the config and the control ─────────────────────────────────────────

  describe "validate_config/1" do
    test "refuses a block without url, user or password" do
      assert {:error, _} = Queuemetrics.validate_config(%{"user" => "robot", "password" => "x"})
      assert {:error, _} = Queuemetrics.validate_config(%{"url" => "http://x", "password" => "x"})
      assert {:error, _} = Queuemetrics.validate_config(%{"url" => "http://x", "user" => "robot"})
    end

    test "refuses an unknown key and a malformed mapping table" do
      base = %{"url" => "http://x", "user" => "robot", "password" => "x"}
      assert {:error, _} = Queuemetrics.validate_config(Map.put(base, "bogus", 1))
      assert {:error, _} = Queuemetrics.validate_config(Map.put(base, "queue_map", %{"a" => 1}))
      assert :ok = Queuemetrics.validate_config(base)

      assert :ok =
               Queuemetrics.validate_config(
                 Map.merge(base, %{
                   "queue_map" => %{"support@acd.qm.example" => "support"},
                   "agent_map" => %{"bob@qm.example" => "Agent/101"},
                   "pause_codes" => %{"autopause" => "11"}
                 })
               )
    end
  end

  test "kelictl queuemetrics status renders the outbox and the exporter" do
    assert {:ok, status} = Queuemetrics.handle_control("status", %{})
    assert is_integer(status.depth)
    assert status.buffer_max == 10_000
    assert status.sink =~ "RecordingSink"
    assert status.subscribed
    refute status.alarm
  end

  # ── Q2 — the call events ────────────────────────────────────────────────────

  test "a simulated call produces ENTERQUEUE → CONNECT → COMPLETEAGENT, in order" do
    create("support")
    add_member(@support, aor("bob"))
    agent("bob")

    # Q3 on the way: the login was exported as an AGENTLOGIN, per member queue
    assert_receive {:qm_pushed, login}, 2_000
    assert login =~ "|support@acd.qm.example|bob|AGENTLOGIN|"

    call = make_ref()
    caller = caller(call, "qm-call-1")
    assert_receive {:next_result, {:ok, rung, _opts}}, 2_000

    # ENTERQUEUE at the entry, with the Call-ID and the queue
    assert_receive {:qm_pushed, enter}, 2_000
    assert enter =~ "|qm-call-1|support@acd.qm.example||ENTERQUEUE|"

    # the answer: CONNECT with the agent (user part of the AOR)
    assert :ok = ended(@support, call, {:answered, rung})
    assert_receive {:qm_pushed, connect}, 2_000
    assert connect =~ "|qm-call-1|support@acd.qm.example|bob|CONNECT|"

    # the caller process dies: the call ends — COMPLETEAGENT with the talk time
    Process.exit(caller, :kill)
    assert_receive {:qm_pushed, complete}, 2_000
    assert complete =~ "|qm-call-1|support@acd.qm.example|bob|COMPLETEAGENT|"

    # the outbox drained, in order, nothing lost
    assert until!(fn -> Queuemetrics.Outbox.status().depth == 0 end)
  end

  test "a ring-out produces RINGNOANSWER and the abandon produces ABANDON" do
    create("support")
    add_member(@support, aor("bob"))
    agent("bob")
    assert_receive {:qm_pushed, _login}, 2_000

    call = make_ref()
    caller = caller(call, "qm-call-2")
    assert_receive {:next_result, {:ok, rung, _opts}}, 2_000
    assert_receive {:qm_pushed, enter}, 2_000
    assert enter =~ "|qm-call-2|"

    # the agent lets it ring out: RINGNOANSWER with the ring seconds
    assert :ok = ended(@support, call, {:no_answer, rung})
    assert_receive {:qm_pushed, ring}, 2_000
    assert ring =~ "|qm-call-2|support@acd.qm.example|bob|RINGNOANSWER|"

    # the caller gives up while waiting: ABANDON
    Process.exit(caller, :kill)
    assert_receive {:qm_pushed, abandon}, 2_000
    assert abandon =~ "|qm-call-2|support@acd.qm.example||ABANDON|"
  end

  test "a call that finds nobody produces ENTERQUEUE then ABANDON" do
    create("emptyq")

    call = make_ref()

    caller =
      spawn(fn ->
        result = Queue.next_target({@acd_domain, "emptyq"}, call, %{method: :INVITE, callid: "qm-call-3"})
        send(self(), {:unused, result})
        Process.sleep(:infinity)
      end)

    assert_receive {:qm_pushed, enter}, 2_000
    assert enter =~ "|qm-call-3|emptyq@acd.qm.example||ENTERQUEUE|"

    Process.exit(caller, :kill)
    assert_receive {:qm_pushed, abandon}, 2_000
    assert abandon =~ "|qm-call-3|emptyq@acd.qm.example||ABANDON|"
  end

  # ── Q3 — the agent events ───────────────────────────────────────────────────

  test "a logout produces AGENTLOGOFF" do
    create("support")
    add_member(@support, aor("bob"))
    agent("bob")
    assert_receive {:qm_pushed, login}, 2_000
    assert login =~ "|bob|AGENTLOGIN|"

    assert :ok = Agents.logout(aor("bob"))
    assert_receive {:qm_pushed, logoff}, 2_000
    assert logoff =~ "|support@acd.qm.example|bob|AGENTLOGOFF|"
  end

  test "an autopause produces PAUSE with its code, and its lifting UNPAUSE" do
    create("support", %{"autopause" => "true", "join_empty" => "true"})
    add_member(@support, aor("bob"))
    agent("bob")
    assert_receive {:qm_pushed, _login}, 2_000

    call = make_ref()
    caller = caller(call, "qm-call-4")
    assert_receive {:next_result, {:ok, rung, _opts}}, 2_000
    assert_receive {:qm_pushed, _enter}, 2_000

    # the agent lets the call ring out: RINGNOANSWER, then the queue's own
    # pause flag is set and exported as a PAUSE with the autopause code
    assert :ok = ended(@support, call, {:no_answer, rung})
    assert_receive {:qm_pushed, ring}, 2_000
    assert ring =~ "|qm-call-4|support@acd.qm.example|bob|RINGNOANSWER|"

    assert_receive {:qm_pushed, pause}, 2_000
    assert pause =~ "|support@acd.qm.example|bob|PAUSE|autopause|"

    Process.exit(caller, :kill)
    assert_receive {:qm_pushed, abandon}, 2_000
    assert abandon =~ "|qm-call-4|"

    # the operator lifts the flag: UNPAUSE
    assert {:ok, _} =
             Queue.handle_control("member unpause", %{
               "domain" => @acd_domain,
               "slug" => "support",
               "aor" => aor("bob")
             })

    assert_receive {:qm_pushed, unpause}, 2_000
    assert unpause =~ "|support@acd.qm.example|bob|UNPAUSE|"
  end

  test "an external agent is exported with his FULL AOR" do
    create("support")
    add_member(@support, "alice@#{@partner}", %{"ext_proxy1" => "pbx1"})

    # the proxy reports the agent open on the queue's domain, where an
    # external member's presence is read (acd-proxy-exterieur.md)
    doc = SIP.Presence.Doc.new("sip:alice@#{@acd_domain}", :open)
    :ok = Presence.report(@acd_domain, "alice", :"sip_servers:pbx1", doc)

    assert_receive {:qm_pushed, login}, 2_000
    assert login =~ "|support@acd.qm.example|alice@#{@partner}|AGENTLOGIN|"
  end
end
