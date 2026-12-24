defmodule Kelix.Mod.Queue.LoginTest do
  @moduledoc """
  The agent login (lot A5 of `docs/design/acd-plan.md`, design §5 of
  `docs/design/DESIGN-ACD.md`): ONE function, `Queue.agent_login` /
  `agent_logout`, called by both login scenarios, with the member's
  `autologin` flag deciding which vector applies —

    * the SUBSCRIBE vector, `agent_login(ctx, aor, queue: slug)`, called by
      `subscribe-agent.exs`: the queue must exist, the AOR must be a member
      of it, and the member must NOT be autologin;
    * the REGISTER vector, `agent_login(ctx, aor)`, called by
      `register-agent.exs`: register = login, applied only to the members
      declared autologin — for anyone else it is a no-op, since that script
      runs for every user of the domain.

  Plus the queues' own presence, driven by their agents: `open` while one
  member can take a call, `open` + RPID `busy` while none can but one is
  still logged in, `closed` when none is — withdrawn on delete
  (`queue_presence_test.exs` covers the full state machine).

  The queue object is declared through the control surface, as in
  `queue_agents_e2e_test.exs`, so the service's sync into the agents table runs
  too; the login flags land on the `Kelix.Mod.Queue.Agents` rows.
  """
  use ExUnit.Case, async: false
  import SIP.Test.Wait

  alias Kelix.Mod.{DialogState, Presence, Queue}
  alias Kelix.Mod.Queue.Agents

  @domain "example.com"
  @acd_domain "acd.example.com"
  @alice "alice@example.com"
  @bob "bob@example.com"

  setup do
    Kelix.Test.Fixtures.serve_domains("""
    [[domain]]
    name = "#{@domain}"

    [[domain]]
    name = "#{@acd_domain}"
    """)

    start_supervised!(Presence)
    start_supervised!({DialogState, retry_ms: 20})

    path = Path.join(System.tmp_dir!(), "kelix-login-#{System.unique_integer([:positive])}.json")
    on_exit(fn -> File.rm_rf!(path) end)
    start_supervised!(Queue.child_spec(:queue, %{"queue_file" => path}))

    {:ok, _} =
      Queue.handle_control("create", %{"domain" => @acd_domain, "slug" => "support"})

    # alice: autologin (register = login); bob: the default, login by SUBSCRIBE
    {:ok, _} =
      Queue.handle_control("member add", %{
        "domain" => @acd_domain,
        "slug" => "support",
        "aor" => @alice,
        "autologin" => "true"
      })

    {:ok, _} =
      Queue.handle_control("member add", %{
        "domain" => @acd_domain,
        "slug" => "support",
        "aor" => @bob
      })

    %{ctx: %{domain: @acd_domain}}
  end

  defp uri(user), do: %SIP.Uri{scheme: "sip:", userpart: user, domain: @domain}

  describe "the SUBSCRIBE path: agent_login(ctx, aor, queue: slug)" do
    test "a member logs in and out; the errors say why a login is refused", %{ctx: ctx} do
      # bob is a member without the flag: the SUBSCRIBE is his vector
      assert :ok = Queue.agent_login(ctx, uri("bob"), queue: "support")
      assert Agents.member(@bob).logged_in == true

      assert :ok = Queue.agent_logout(ctx, uri("bob"), queue: "support")
      assert Agents.member(@bob).logged_in == false

      # the AOR as a plain string is read the same
      assert :ok = Queue.agent_login(ctx, @bob, queue: "support")
      assert Agents.member(@bob).logged_in == true
      assert :ok = Queue.agent_logout(ctx, @bob, queue: "support")

      # no such queue on the context's domain
      assert {:error, :unknown_queue} = Queue.agent_login(ctx, uri("bob"), queue: "ghost")

      # a subscriber who is not a member is refused
      assert {:error, :not_a_member} = Queue.agent_login(ctx, uri("carol"), queue: "support")
      assert Agents.member("carol@#{@domain}") == nil

      # an autologin member's login is its REGISTER, not a SUBSCRIBE
      assert {:error, :autologin} = Queue.agent_login(ctx, uri("alice"), queue: "support")
      assert Agents.member(@alice).logged_in == false

      # logout is idempotent, and never touches the autologin member
      assert :ok = Queue.agent_login(ctx, uri("bob"), queue: "support")
      assert :ok = Queue.agent_logout(ctx, uri("alice"), queue: "support")
      assert Agents.member(@bob).logged_in == true
    end
  end

  describe "the REGISTER path: agent_login(ctx, aor) (register = login)" do
    test "an autologin member is logged in by its REGISTER, out when the registration goes", %{
      ctx: ctx
    } do
      assert :ok = Queue.agent_login(ctx, uri("alice"))
      assert Agents.member(@alice).logged_in == true

      assert :ok = Queue.agent_logout(ctx, uri("alice"))
      assert Agents.member(@alice).logged_in == false

      # the AOR as a plain string
      assert :ok = Queue.agent_login(ctx, @alice)
      assert Agents.member(@alice).logged_in == true
    end

    test "a member without the flag is NOT logged in by its REGISTER; nor is a plain user", %{
      ctx: ctx
    } do
      assert :ok = Queue.agent_login(ctx, uri("bob"))
      assert Agents.member(@bob).logged_in == false

      # not a member of any queue: no row, and still :ok — the script runs for
      # every user of the domain
      assert :ok = Queue.agent_login(ctx, uri("carol"))
      assert Agents.member("carol@#{@domain}") == nil

      assert :ok = Queue.agent_logout(ctx, uri("bob"))
      assert Agents.member(@bob).logged_in == false
    end
  end

  describe "the queue's own presence" do
    test "closed while no member is logged in, busy once one is, withdrawn on delete", %{ctx: ctx} do
      # the setup's members are not logged in: the queue is absent
      assert until!(fn ->
               case Presence.presentity(@acd_domain, "support") do
                 %{status: "closed"} -> true
                 _other -> false
               end
             end)

      # bob logs in (SUBSCRIBE vector) — connected but not present here, so
      # not available: the queue is busy
      assert :ok = Queue.agent_login(ctx, uri("bob"), queue: "support")

      assert until!(fn ->
               case Presence.presentity(@acd_domain, "support") do
                 %{status: "open", activity: "busy"} -> true
                 _other -> false
               end
             end)

      assert :ok = Queue.agent_logout(ctx, uri("bob"), queue: "support")

      assert until!(fn ->
               case Presence.presentity(@acd_domain, "support") do
                 %{status: "closed"} -> true
                 _other -> false
               end
             end)

      # deleted: the report is withdrawn, and the presentity with it — it
      # existed only through the queue's report
      assert {:ok, _} =
               Queue.handle_control("delete", %{
                 "domain" => @acd_domain,
                 "slug" => "support"
               })

      assert until!(fn -> not Presence.exists?(@acd_domain, "support") end)
    end
  end
end
