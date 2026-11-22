defmodule Kelix.Mod.Queue.AgentsTest do
  @moduledoc """
  The agents table (lot A3 of `docs/design/acd-plan.md`, design decision 3 of
  `docs/design/DESIGN-ACD.md`): one ETS row per member, fed by the presence panel
  and the dialog feed of each domain that has a member — what a member's
  `available` / `paused` / ringing / on-call state is read from — the
  reservations taken with `:ets.insert_new/2`, and the resubscribe after either
  feed restarts.

  Presence and dialogs are the real modules; the dialogs are stand-in processes
  pushing what `SIP.Dialog.Events` pushes, as in `dialog_state_test.exs`.
  """
  use ExUnit.Case, async: false
  import SIP.Test.Wait

  alias Kelix.Mod.{DialogState, Presence}
  alias Kelix.Mod.Queue.Agents

  @domain "agents.example"
  @other "other.example"
  @bob "bob@#{@domain}"

  setup do
    Kelix.Test.Fixtures.serve_domains("""
    [[domain]]
    name = "#{@domain}"

    [[domain]]
    name = "#{@other}"
    """)

    start_supervised!(Presence)
    start_supervised!({DialogState, retry_ms: 20})
    start_supervised!({Agents, retry_ms: 20, sweep_ms: 100})
    :ok = Agents.sync_members([@bob, "carol@#{@domain}"])
    :ok
  end

  # ── publications ────────────────────────────────────────────────────────────

  # One publisher per user: the same flow on every publication, so an initial
  # PUBLISH replaces the previous one instead of stacking beside it.
  @flow %{received: {:udp, {10, 0, 0, 9}, 5060}, tp_pid: self(), tp_module: SIP.Transport.Mockup}

  defp publish(user, opts \\ []) do
    domain = Keyword.get(opts, :domain, @domain)
    status = Keyword.get(opts, :status, :open)

    doc =
      SIP.Presence.Doc.new("sip:#{user}@#{domain}", status,
        activity: Keyword.get(opts, :activity)
      )

    pub =
      %SIP.Publication{
        username: user,
        domain: domain,
        event: "presence",
        etag: Keyword.get(opts, :etag),
        operation: Keyword.get(opts, :operation, :initial),
        content_type: "application/pidf+xml",
        body: "<presence/>",
        doc: doc,
        sender: "sip:#{user}@#{domain}",
        flow: @flow
      }
      |> SIP.Publication.grant(Keyword.get(opts, :expires, 3600))

    Presence.publish(domain, pub)
  end

  # ── stand-in dialogs ────────────────────────────────────────────────────────

  defp fake_dialog do
    pid = spawn(fn -> Process.sleep(:infinity) end)
    on_exit(fn -> Process.exit(pid, :kill) end)
    pid
  end

  defp dinfo(callid, state, opts \\ []) do
    %{
      callid: callid,
      fromtag: "ftag-" <> callid,
      totag: if(state == :trying, do: nil, else: "ttag-" <> callid),
      direction: :outbound,
      method: :INVITE,
      state: state,
      event: Keyword.get(opts, :event),
      remote_aor: %SIP.Uri{scheme: "sip:", userpart: "bob", domain: @domain},
      from: %SIP.Uri{userpart: "alice", domain: @domain},
      to: %SIP.Uri{userpart: "bob", domain: @domain},
      ruri: nil,
      created_at: DateTime.utc_now(),
      confirmed_at: if(state == :confirmed, do: DateTime.utc_now())
    }
  end

  defp push(dlg, info), do: send(DialogState, {:sip_dialog, dlg, info})

  # ── the rows ────────────────────────────────────────────────────────────────

  describe "sync_members/1" do
    test "one row per member, absent until something is read for it" do
      assert %{} = row = Agents.member(@bob)
      assert row.aor == @bob
      assert row.domain == @domain
      assert row.logged_in == false
      assert row.present == false
      assert row.paused == false
      assert row.dialogs == %{}
      assert row.reservation == nil
      assert row.wrapup_until == nil

      assert Agents.state(@bob) == :absent
      assert Agents.state("ghost@#{@domain}") == :absent
      assert Enum.map(Agents.members(), & &1.aor) == [@bob, "carol@#{@domain}"]
    end

    test "a removed member loses its row and its reservation" do
      assert {:ok, :me} = Agents.reserve(@bob, :me)
      assert :ok = Agents.sync_members(["carol@#{@domain}"])

      assert Agents.member(@bob) == nil
      assert Agents.reserved?(@bob) == false
      assert Enum.map(Agents.members(), & &1.aor) == ["carol@#{@domain}"]
    end
  end

  # ── presence: the two readings of SIP.Presence.Doc ──────────────────────────

  describe "the presence panel" do
    test "open makes the member logged_out until it logs in, then available; away, busy and do-not-disturb pause it; plain open restores" do
      assert {:ok, _, _} = publish("bob")
      assert until!(fn -> Agents.state(@bob) == :logged_out end)
      assert Agents.member(@bob).present == true
      assert Agents.member(@bob).paused == false

      assert :ok = Agents.login(@bob)
      assert until!(fn -> Agents.state(@bob) == :available end)

      for activity <- [:away, :busy, "do-not-disturb"] do
        assert {:ok, _, _} = publish("bob", activity: activity)
        assert until!(fn -> Agents.state(@bob) == :paused end), "activity #{inspect(activity)}"
        assert Agents.member(@bob).paused == true
      end

      assert {:ok, _, _} = publish("bob")
      assert until!(fn -> Agents.state(@bob) == :available end)

      # a closed document: absent, and asking for nothing
      assert {:ok, _, _} = publish("bob", status: :closed, activity: :away)
      assert until!(fn -> Agents.state(@bob) == :absent end)
      assert Agents.member(@bob).present == false

      assert :ok = Presence.remove(@domain, "bob")
      assert until!(fn -> Agents.state(@bob) == :absent end)

      # logged out again: back to logged_out once present
      assert :ok = Agents.logout(@bob)
      assert {:ok, _, _} = publish("bob")
      assert until!(fn -> Agents.state(@bob) == :logged_out end)
    end

    test "another member's publication does not move this one" do
      assert {:ok, _, _} = publish("carol")
      assert until!(fn -> Agents.state("carol@#{@domain}") == :logged_out end)
      assert Agents.state(@bob) == :absent
    end
  end

  # ── the dialog feed ─────────────────────────────────────────────────────────

  describe "the dialog feed" do
    test "ringing, confirmed, terminated: the member follows the call" do
      assert {:ok, _, _} = publish("bob")
      assert :ok = Agents.login(@bob)
      assert until!(fn -> Agents.state(@bob) == :available end)

      dlg = fake_dialog()
      push(dlg, dinfo("qa-1", :early))
      assert until!(fn -> Agents.state(@bob) == :ringing end)
      assert Map.keys(Agents.member(@bob).dialogs) == ["qa-1"]

      push(dlg, dinfo("qa-1", :confirmed))
      assert until!(fn -> Agents.state(@bob) == :on_call end)

      push(dlg, dinfo("qa-1", :terminated, event: :remote_bye))
      assert until!(fn -> Agents.state(@bob) == :available end)
      assert Agents.member(@bob).dialogs == %{}
    end

    test "a dialog of another AOR does not count" do
      assert {:ok, _, _} = publish("bob")
      assert {:ok, _, _} = publish("carol")
      assert :ok = Agents.login(@bob)
      assert :ok = Agents.login("carol@#{@domain}")
      assert until!(fn -> Agents.state(@bob) == :available end)
      assert until!(fn -> Agents.state("carol@#{@domain}") == :available end)

      dlg = fake_dialog()

      other = %{
        dinfo("qa-2", :confirmed)
        | remote_aor: %SIP.Uri{userpart: "carol", domain: @domain}
      }

      push(dlg, other)
      refute until(fn -> Agents.state(@bob) != :available end, 300)
      assert until!(fn -> Agents.state("carol@#{@domain}") == :on_call end)
    end
  end

  # ── reservations ────────────────────────────────────────────────────────────

  describe "reserve/2 and release/2" do
    test "two concurrent reservations of one agent, one wins" do
      results =
        for _i <- 1..2 do
          Task.async(fn -> Agents.reserve(@bob, make_ref()) end) |> Task.await(5_000)
        end

      assert Enum.count(results, &match?({:ok, _}, &1)) == 1
      assert Enum.count(results, &match?({:error, :reserved}, &1)) == 1
      assert Agents.reserved?(@bob)
    end

    test "an unknown member is refused; release by the owner frees; a dead owner releases on its own" do
      assert {:error, :unknown_member} = Agents.reserve("ghost@#{@domain}", :x)

      assert {:ok, :me} = Agents.reserve(@bob, :me)
      assert {:error, :reserved} = Agents.reserve(@bob, :other)
      assert Agents.member(@bob).reservation == :me

      # not the owner: no-op, the reservation stays
      assert :ok = Agents.release(@bob, :other)
      assert Agents.reserved?(@bob)

      assert :ok = Agents.release(@bob, :me)
      assert Agents.reserved?(@bob) == false
      assert Agents.member(@bob).reservation == nil

      owner = spawn(fn -> Process.sleep(:infinity) end)
      assert {:ok, ^owner} = Agents.reserve(@bob, owner)
      Process.exit(owner, :kill)
      assert until!(fn -> Agents.reserved?(@bob) == false end)
      assert Agents.member(@bob).reservation == nil
    end
  end

  # ── resubscribing ───────────────────────────────────────────────────────────

  describe "either feed restarting" do
    test "a presence restart is a resubscribe: the state is read again on the new collection" do
      assert {:ok, _, _} = publish("bob")
      assert :ok = Agents.login(@bob)
      assert until!(fn -> Agents.state(@bob) == :available end)

      stop_supervised!(Presence)
      start_supervised!(Presence)

      # the new collection holds nothing: the member is absent again
      assert until!(fn -> Agents.state(@bob) == :absent end)

      # and a publication on the new collection reaches the table: resubscribed
      assert {:ok, _, _} = publish("bob")
      assert until!(fn -> Agents.state(@bob) == :available end)
    end

    test "a dialog_state restart is a resubscribe" do
      assert {:ok, _, _} = publish("bob")
      assert :ok = Agents.login(@bob)
      assert until!(fn -> Agents.state(@bob) == :available end)

      dlg = fake_dialog()
      push(dlg, dinfo("qa-r1", :early))
      assert until!(fn -> Agents.state(@bob) == :ringing end)

      stop_supervised!(DialogState)
      start_supervised!({DialogState, retry_ms: 20})

      push(dlg, dinfo("qa-r2", :confirmed))
      assert until!(fn -> Agents.state(@bob) == :on_call end)
    end
  end

  # ── domains ─────────────────────────────────────────────────────────────────

  test "a domain added later is followed (the sweep)" do
    # only @domain is served for now
    %{path: path} = Kelix.Test.Fixtures.write_domains("[[domain]]\nname = \"#{@domain}\"\n")
    :ok = Kelix.Domains.reload(path)
    :ok = Agents.sync_members([@bob, "carol@#{@other}"])

    # published, but no panel is subscribed on @other yet: carol stays absent
    assert {:ok, _, _} = publish("carol", domain: @other)
    refute until(fn -> Agents.state("carol@#{@other}") == :logged_out end, 300)

    # the domain appears: the sweep subscribes it and the snapshot is read
    Kelix.Test.Fixtures.serve_domains("""
    [[domain]]
    name = "#{@domain}"

    [[domain]]
    name = "#{@other}"
    """)

    assert until!(fn -> Agents.state("carol@#{@other}") == :logged_out end, 3_000)
  end
end
