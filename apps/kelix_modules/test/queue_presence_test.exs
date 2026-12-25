defmodule Kelix.Mod.Queue.PresenceTest do
  @moduledoc """
  The queue's own presence, driven by its agents (design §5 of
  `docs/design/DESIGN-ACD.md`): `open` while one member can take a call,
  `open` + RPID `busy` while none can but at least one is still logged in
  (pause, wrap-up, ringing included), `closed` when no member is logged in at
  all — reported with `Kelix.Mod.Presence.report/4` on the queue module's
  authority, only when the mapped state changes, and withdrawn when the queue
  is deleted.

  The availability reading is the queue server's own fold
  (`Kelix.Mod.Queue.Server.available?/3`), so the presence cannot drift from
  the distribution.
  """
  use ExUnit.Case, async: false
  import SIP.Test.Wait

  alias Kelix.Mod.{DialogState, Presence, Queue, Registrar}
  alias Kelix.Mod.Queue.Agents

  @domain "example.com"
  @acd_domain "acd.example.com"
  @bob "bob@example.com"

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

    path = Path.join(System.tmp_dir!(), "kelix-presence-#{System.unique_integer([:positive])}.json")
    on_exit(fn -> File.rm_rf!(path) end)
    start_supervised!(Queue.child_spec(:queue, %{"queue_file" => path, "poll_ms" => 50}))

    {:ok, _} =
      Queue.handle_control("create", %{"domain" => @acd_domain, "slug" => "support"})

    {:ok, _} =
      Queue.handle_control("member add", %{
        "domain" => @acd_domain,
        "slug" => "support",
        "aor" => @bob
      })

    :ok
  end

  defp uri(user), do: %SIP.Uri{scheme: "sip:", userpart: user, domain: @domain}

  # The composite reading a watcher of the queue's presentity gets.
  defp presentity, do: Presence.presentity(@acd_domain, "support")

  defp register_bob do
    req = %{
      method: :REGISTER,
      to: uri("bob"),
      ruri: uri("bob"),
      contact: %SIP.Uri{scheme: "sip:", userpart: "bob", domain: "10.0.0.9", port: 5060},
      expires: 3600,
      callid: "reg-bob-#{System.unique_integer([:positive])}"
    }

    {:registered, _} = Registrar.save(req, @domain)
    :ok = Presence.registration_changed(@domain, "bob")
  end

  test "absent quand aucun agent n'est connecté, occupée dès qu'un l'est, disponible quand il peut prendre un appel" do
    # nobody is logged in: the queue is absent
    assert until!(fn ->
             case presentity() do
               %{status: "closed"} -> true
               _other -> false
             end
           end)

    # bob logs in but is not registered: connected, not present, so not
    # available — the queue is busy
    assert :ok = Agents.login(@bob)

    assert until!(fn ->
             case presentity() do
               %{status: "open", activity: "busy"} -> true
               _other -> false
             end
           end)

    # bob registers: a registered user is present, so he can take a call —
    # the queue is available (open, no busy activity)
    register_bob()

    # 5 s rather than the 2 s default: this wait crosses Registrar, Presence
    # and the queue's own report, and it is the one the suite has been seen to
    # miss on a heavily loaded host — not because of another test (the suite is
    # green with this file alone, with either half, and with it run last), but
    # because the whole propagation chain is timing-sensitive under CPU+IO
    # contention. CI's 6-case runner has never missed it.
    assert until!(
             fn ->
               case presentity() do
                 %{status: "open"} = row -> is_nil(Map.get(row, :activity))
                 _other -> false
               end
             end,
             5_000
           )

    # bob goes into wrap-up: not available, still logged in — busy again
    assert :ok = Agents.set_wrapup(@bob, System.monotonic_time(:millisecond) + 60_000)

    assert until!(fn ->
             case presentity() do
               %{status: "open", activity: "busy"} -> true
               _other -> false
             end
           end)

    assert :ok = Agents.set_wrapup(@bob, nil)

    assert until!(fn ->
             case presentity() do
               %{status: "open"} = row -> is_nil(Map.get(row, :activity))
               _other -> false
             end
           end)

    # bob logs out: nobody is connected any more — absent
    assert :ok = Agents.logout(@bob)

    assert until!(fn ->
             case presentity() do
               %{status: "closed"} -> true
               _other -> false
             end
           end)
  end

  test "la présence est retirée quand la file est supprimée" do
    # the queue exists through its report: a watcher can subscribe to it
    assert until!(fn -> Presence.exists?(@acd_domain, "support") end)

    assert {:ok, _} =
             Queue.handle_control("delete", %{"domain" => @acd_domain, "slug" => "support"})

    assert until!(fn -> not Presence.exists?(@acd_domain, "support") end)
  end
end
