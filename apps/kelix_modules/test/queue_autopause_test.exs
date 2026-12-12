defmodule Kelix.Mod.Queue.AutopauseTest do
  @moduledoc """
  Lot A9 of `docs/design/acd-plan.md`: `autopause` — a queue option, off by
  default, under which an agent who lets a call ring out is paused by the queue.

  §4 point 1 is decided as proposed: **the ring timeout only** pauses — a `486`
  or a `603` is an answer and does not. The flag is the queue's, kept in the
  state file, lifted by `member unpause` or by the agent publishing `open` with
  no pausing activity.

  The proves of the lot:

    * with `autopause` on, an agent whose attempt ends `{:no_answer, _}` is not
      offered the next call, and the flag is in the queue's definition;
    * a `{:rejected, _, 486}` does NOT pause the agent;
    * after `member unpause`, the agent is offered calls again;
    * after the agent publishes `open` with no pausing activity, the flag is
      lifted on its own.
  """
  use ExUnit.Case, async: false
  import SIP.Test.Wait

  alias Kelix.Mod.{DialogState, Presence, Queue, Registrar}
  alias Kelix.Mod.Queue.Agents

  @domain "ap.example"
  @acd_domain "acd.ap.example"
  @support {@acd_domain, "support"}

  defp aor(user), do: "#{user}@#{@domain}"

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

    path = Path.join(System.tmp_dir!(), "kelix-ap-#{System.unique_integer([:positive])}.json")
    on_exit(fn -> File.rm_rf!(path) end)
    start_supervised!(Queue.child_spec(:queue, %{"queue_file" => path, "poll_ms" => 50}))

    :ok
  end

  # ── helpers, on the model of queue_distribution_test.exs ─────────────────────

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

  defp publish(user, activity \\ nil) do
    doc =
      case activity do
        nil -> SIP.Presence.Doc.new("sip:#{user}@#{@domain}", :open)
        a -> SIP.Presence.Doc.new("sip:#{user}@#{@domain}", :open) |> Map.put(:activity, a)
      end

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

  defp create(extra) do
    {:ok, _} =
      Queue.handle_control(
        "create",
        Map.merge(%{"domain" => @acd_domain, "slug" => "support"}, extra)
      )
  end

  defp add_member(user) do
    {:ok, _} =
      Queue.handle_control("member add", %{
        "domain" => @acd_domain,
        "slug" => "support",
        "aor" => aor(user)
      })

    assert until!(fn -> Agents.member(aor(user)) != nil end)
    :ok
  end

  defp next(call), do: Queue.next_target(@support, call, %{method: :INVITE, callid: "ap-#{inspect(call)}"})
  defp ended(call, outcome), do: Queue.attempt_ended(@support, call, outcome)

  defp autopaused?(user) do
    {:ok, %{members: members}} =
      Queue.handle_control("show", %{"domain" => @acd_domain, "slug" => "support"})

    members |> Enum.find(&(&1.aor == aor(user))) |> Map.get(:autopaused)
  end

  # ── the proves of the lot ────────────────────────────────────────────────────

  test "an agent who lets a call ring out is autopaused and not offered the next call" do
    create(%{"autopause" => "true", "join_empty" => "true"})
    add_member("bob")
    agent("bob")

    call = make_ref()
    assert {:ok, rung, opts} = next(call)
    assert opts[:aor].userpart == "bob"

    # the ring timeout: nobody took the call
    ended(call, {:no_answer, rung})

    # the flag is the queue's, in its definition (and so in the state file)
    assert until!(fn -> autopaused?("bob") end)
    assert autopaused?("bob") == true

    # the next call is not offered to bob: nobody available, the caller waits
    assert {:wait, _} = next(make_ref())
  end

  test "a 486 is an answer: it does not pause the agent" do
    create(%{"autopause" => "true", "join_empty" => "true"})
    add_member("bob")
    agent("bob")

    call = make_ref()
    assert {:ok, rung, opts} = next(call)
    assert opts[:aor].userpart == "bob"

    ended(call, {:rejected, rung, 486})

    # a refusal is an answer: no pause, even with autopause on
    Process.sleep(300)
    assert autopaused?("bob") == false

    # bob is offered the next call again
    assert {:ok, _rung, opts2} = next(make_ref())
    assert opts2[:aor].userpart == "bob"
  end

  test "member unpause lifts the flag and the agent is offered calls again" do
    create(%{"autopause" => "true", "join_empty" => "true"})
    add_member("bob")
    agent("bob")

    call = make_ref()
    assert {:ok, rung, _opts} = next(call)
    ended(call, {:no_answer, rung})
    assert until!(fn -> autopaused?("bob") end)

    {:ok, _} =
      Queue.handle_control("member unpause", %{
        "domain" => @acd_domain,
        "slug" => "support",
        "aor" => aor("bob")
      })

    assert autopaused?("bob") == false
    assert {:ok, _rung, opts} = next(make_ref())
    assert opts[:aor].userpart == "bob"
  end

  test "publishing open with no pausing activity lifts the flag on its own" do
    create(%{"autopause" => "true", "join_empty" => "true"})
    add_member("bob")
    agent("bob")

    call = make_ref()
    assert {:ok, rung, _opts} = next(call)
    ended(call, {:no_answer, rung})
    assert until!(fn -> autopaused?("bob") end)

    # the agent comes back and says so: open, no pausing activity
    publish("bob")

    assert until!(fn -> autopaused?("bob") == false end), "flag lifted by the open publication"
    assert {:ok, _rung, opts} = next(make_ref())
    assert opts[:aor].userpart == "bob"
  end

  test "publishing a pausing activity does not lift the flag" do
    create(%{"autopause" => "true", "join_empty" => "true"})
    add_member("bob")
    agent("bob")

    call = make_ref()
    assert {:ok, rung, _opts} = next(call)
    ended(call, {:no_answer, rung})
    assert until!(fn -> autopaused?("bob") end)

    publish("bob", "away")

    # still paused: the publication asks for a pause
    Process.sleep(300)
    assert autopaused?("bob") == true
    assert Agents.state(aor("bob")) == :paused
  end
end
