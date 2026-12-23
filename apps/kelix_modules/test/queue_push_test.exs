defmodule Kelix.Mod.Queue.PushTest do
  @moduledoc """
  The live view (lot A7 of `docs/design/acd-plan.md`, design §6 of
  `docs/design/DESIGN-ACD.md`): `Kelix.Control.subscribe_queues/2` answers the
  queues of a domain as they stand, and `pid` then receives
  `{:kelix_queues, domain, {:upsert, row}}` — a whole row, never a diff — at each
  member state change and each call entering or leaving, and
  `{:kelix_queues, domain, {:remove, slug}}` when a queue is deleted.

  The row is what `show` renders plus each member's live `state`, the
  `waiting` calls with their `position`, `wait`, `caller` (the From AOR) and
  `offered` agent, and the `active` calls (answered, caller still alive) with
  their `caller`, `agent`, `wait` and `talk`.
  """
  use ExUnit.Case, async: false
  import SIP.Test.Wait

  alias Kelix.Mod.{DialogState, Presence, Queue, Registrar}
  alias Kelix.Mod.Queue.Agents

  @domain "push.example"
  @acd_domain "acd.push.example"
  @support {@acd_domain, "support"}
  @bob "bob@#{@domain}"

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

    path = Path.join(System.tmp_dir!(), "kelix-push-#{System.unique_integer([:positive])}.json")
    on_exit(fn -> File.rm_rf!(path) end)
    start_supervised!(Queue.child_spec(:queue, %{"queue_file" => path, "poll_ms" => 50}))

    # what Kelix.Control.subscribe_queues/2 resolves through
    Kelix.Test.Fixtures.with_module("queue", Queue)

    {:ok, _} =
      Queue.handle_control("create", %{"domain" => @acd_domain, "slug" => "support"})

    {:ok, _} =
      Queue.handle_control("member add", %{
        "domain" => @acd_domain,
        "slug" => "support",
        "aor" => @bob
      })

    assert until!(fn -> Agents.member(@bob) != nil end)
    :ok
  end

  defp register(user) do
    req = %{
      method: :REGISTER,
      to: %SIP.Uri{userpart: user, domain: @domain},
      ruri: %SIP.Uri{userpart: user, domain: @domain},
      contact: %SIP.Uri{userpart: user, domain: "10.0.0.1", port: 5060},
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

  # Wait for an upsert of the support queue whose member `aor` is in `state`,
  # consuming the intermediate rows (a registration and a publication can each
  # push one).
  defp wait_member_state(aor, state) do
    receive do
      {:kelix_queues, @acd_domain, {:upsert, row}} ->
        if row.slug == "support" and member_state(row, aor) == state do
          row
        else
          wait_member_state(aor, state)
        end
    after
      5_000 -> flunk("no upsert of support with #{aor} in state #{inspect(state)}")
    end
  end

  # Wait for an upsert of the support queue holding exactly `n` waiting calls.
  defp wait_waiting(n) do
    receive do
      {:kelix_queues, @acd_domain, {:upsert, row}} ->
        if row.slug == "support" and length(row.waiting) == n do
          row
        else
          wait_waiting(n)
        end
    after
      5_000 -> flunk("no upsert of support with #{n} waiting call(s)")
    end
  end

  # Wait for an upsert of the support queue holding exactly `n` active calls.
  defp wait_active(n) do
    receive do
      {:kelix_queues, @acd_domain, {:upsert, row}} ->
        if row.slug == "support" and length(row.active) == n do
          row
        else
          wait_active(n)
        end
    after
      5_000 -> flunk("no upsert of support with #{n} active call(s)")
    end
  end

  defp member_state(row, aor) do
    row.members |> Enum.find(&(&1.aor == aor)) |> Map.get(:state)
  end

  # ── the proves of the lot ────────────────────────────────────────────────────

  test "the snapshot, then a whole row at each member state change" do
    {:ok, %{domain: @acd_domain, owner: owner, queues: [row]}} =
      Kelix.Control.subscribe_queues(self(), @acd_domain)

    assert is_pid(owner)
    assert row.slug == "support"
    assert member_state(row, @bob) == :absent

    # the agent registers and publishes: present but not logged in
    register("bob")
    publish("bob")
    assert wait_member_state(@bob, :logged_out)

    # the login and the logout are pushed the same way
    assert :ok = Agents.login(@bob)
    assert wait_member_state(@bob, :available)

    assert :ok = Agents.logout(@bob)
    assert wait_member_state(@bob, :logged_out)

    assert :ok = Kelix.Control.unsubscribe_queues(self(), @acd_domain)
  end

  test "a call entering the queue and leaving it pushes the row with the waiting list" do
    {:ok, _} =
      Queue.handle_control("update", %{
        "domain" => @acd_domain,
        "slug" => "support",
        "join_empty" => "true"
      })

    {:ok, %{queues: [_]}} = Kelix.Control.subscribe_queues(self(), @acd_domain)

    # a call asks for a target and is parked: it enters the waiting list
    call = make_ref()

    assert {:wait, _} =
             Queue.next_target(@support, call, %{
               method: :INVITE,
               callid: "push-1",
               from: %SIP.Uri{userpart: "+33612345678", domain: @domain}
             })

    row = wait_waiting(1)

    assert [%{position: 1, wait: wait, caller: caller, offered: offered}] = row.waiting
    assert is_integer(wait) and wait >= 0
    assert caller == "+33612345678@#{@domain}"
    # parked: nobody is being rung
    assert offered == nil

    # the call is answered and leaves: the waiting list is empty again
    assert :ok =
             Queue.attempt_ended(@support, call, {:answered, %SIP.Uri{userpart: "bob", domain: @domain}})

    assert wait_waiting(0).waiting == []
  end

  test "a call being rung pushes the row with the offered agent" do
    {:ok, %{queues: [_]}} = Kelix.Control.subscribe_queues(self(), @acd_domain)

    register("bob")
    publish("bob")
    assert :ok = Agents.login(@bob)
    assert wait_member_state(@bob, :available)

    call = make_ref()

    assert {:ok, _rung, _opts} =
             Queue.next_target(@support, call, %{
               method: :INVITE,
               callid: "push-2",
               from: %SIP.Uri{userpart: "+33698765432", domain: @domain}
             })

    row = wait_offered()

    assert [%{position: 1, caller: caller, offered: offered}] = row.waiting
    assert caller == "+33698765432@#{@domain}"
    assert offered == @bob
  end

  # Wait for an upsert of the support queue whose first waiting call has an
  # offered agent, consuming the intermediate rows.
  defp wait_offered do
    receive do
      {:kelix_queues, @acd_domain, {:upsert, row}} ->
        if row.slug == "support" and
             match?([%{offered: offered} | _] when offered != nil, row.waiting) do
          row
        else
          wait_offered()
        end
    after
      5_000 -> flunk("no upsert of support with an offered agent")
    end
  end

  test "an answered call is pushed in the active list until its caller hangs up" do
    {:ok, %{queues: [_]}} = Kelix.Control.subscribe_queues(self(), @acd_domain)

    register("bob")
    publish("bob")
    assert :ok = Agents.login(@bob)
    wait_member_state(@bob, :available)

    # The caller is its own process: the queue monitors it, and the call ends
    # when it dies — the test process could not hang up itself mid-test.
    parent = self()

    caller =
      spawn(fn ->
        call = make_ref()

        reply =
          Queue.next_target(@support, call, %{
            method: :INVITE,
            callid: "push-3",
            from: %SIP.Uri{userpart: "+33611122233", domain: @domain}
          })

        send(parent, {:next_target_reply, reply, call})

        receive do
          :hang_up -> :ok
        end
      end)

    assert_receive {:next_target_reply, {:ok, _rung, _opts}, call}, 5_000
    wait_offered()

    # bob answers: the call leaves the waiting list and enters the active one,
    # with its caller, its agent, its wait and its talk time
    assert :ok =
             Queue.attempt_ended(@support, call, {:answered, %SIP.Uri{userpart: "bob", domain: @domain}})

    row = wait_active(1)
    assert row.waiting == []

    assert [%{caller: caller_aor, agent: agent, wait: wait, talk: talk}] = row.active
    assert caller_aor == "+33611122233@#{@domain}"
    assert agent == @bob
    assert is_integer(wait) and wait >= 0
    assert is_integer(talk) and talk >= 0

    # the caller hangs up: the call leaves the active list and the row is
    # pushed again without it
    send(caller, :hang_up)
    assert wait_active(0).active == []
  end

  test "deleting the queue pushes :remove" do
    {:ok, %{queues: [_]}} = Kelix.Control.subscribe_queues(self(), @acd_domain)

    {:ok, _} =
      Queue.handle_control("delete", %{"domain" => @acd_domain, "slug" => "support"})

    assert_receive {:kelix_queues, @acd_domain, {:remove, "support"}}, 5_000
  end
end
