defmodule Kelix.Mod.QueueExternalAgentsTest do
  @moduledoc """
  The external agents of `docs/design/acd-proxy-exterieur.md` — lots E1 to E6:

    * E1 — a member declares `ext_proxy1` / `ext_proxy2`, persisted in the state
      file; a local member is unchanged, and an external one may live on a
      domain this node does not serve;
    * E2 — the probes report under the per-slug source;
    * E3 — the sip_servers service launches one watcher instance per
      (proxy, AOR, package) and stops them when the AOR or the proxy goes;
    * E4 — the queue service attaches the AOR to the proxy at the sync, and
      detaches it only when no member of any queue references the couple;
    * E5 — the agents table reads an external member's presence on the queue's
      domain, folds `invalid` and the `on-the-phone` activity;
    * E6 — `SipServers.proxy_target/3` stamps the AOR on the proxy's resolved
      hop, and the queue server calls an external member through it, with
      `ext_proxy2` as the fallback and `aor: nil` on the leg.

  The proxy is a mockup peer, as in `sip_servers_remote_aors_test.exs`; the
  watcher pool is a stand-in that records its launches in an ETS table.
  """
  use ExUnit.Case, async: false
  import SIP.Test.Wait

  alias Kelix.Mod.{Presence, Queue, SipServers}
  alias Kelix.Mod.Queue.Agents

  @domain "example.com"
  @acd_domain "acd.example.com"
  @partner "partner.net"
  @support {@acd_domain, "support"}
  @sales {@acd_domain, "sales"}

  @pool_table :kelix_external_agents_pool

  # The watcher pool stand-in: launches are recorded in a public ETS table the
  # test owns, and the instance is a sleeper the shutdown kills.
  defmodule FakeWatcherPool do
    @table :kelix_external_agents_pool

    def launch(route, args) do
      id = System.unique_integer([:positive])
      pid = spawn(fn -> Process.sleep(:infinity) end)
      :ets.insert(@table, {id, pid, route, args})
      {:ok, %{id: id, pid: pid}}
    end

    def shutdown(id, _reason) do
      case :ets.lookup(@table, id) do
        [{^id, pid, _route, _args}] ->
          Process.exit(pid, :kill)
          :ets.delete(@table, id)
          :ok

        [] ->
          {:error, :not_found}
      end
    end

    def list() do
      for {id, pid, route, _args} <- :ets.tab2list(@table) do
        %{id: id, pid: pid, domain: route.domain, function: route.function, script: route.script}
      end
    end
  end

  # Every server of this suite lives at a 10.0.3.x address of its own.
  defmodule FakeDns do
    def resolve(server) do
      targets =
        for uri <- [server.primary_uri, server.backup_uri], uri != nil, into: %{} do
          {:ok, parsed} = SIP.Uri.parse(uri)
          n = :erlang.phash2(parsed.domain, 250) + 1
          {uri, [{"UDP", {10, 0, 3, n}, 5060}]}
        end

      {:ok, targets, 300}
    end
  end

  setup_all do
    Kelix.Test.Fixtures.serve_domains("""
    [[domain]]
    name = "#{@domain}"

    [[domain]]
    name = "#{@acd_domain}"
    """)

    Application.put_env(:kelix_modules, :sip_servers_resolver, FakeDns)
    Application.put_env(:kelix_modules, :sip_servers_watcher_pool, FakeWatcherPool)

    on_exit(fn ->
      Application.delete_env(:kelix_modules, :sip_servers_resolver)
      Application.delete_env(:kelix_modules, :sip_servers_watcher_pool)

      empty = Path.join(System.tmp_dir!(), "kelix_ext_domains_empty.toml")
      File.write!(empty, "")
      _ = Kelix.Domains.reload(empty)
      File.rm(empty)
    end)

    :ok
  end

  setup do
    :ets.new(@pool_table, [:named_table, :public, :set])
    on_exit(fn ->
      try do
        :ets.delete(@pool_table)
      catch
        :error, _ -> :ok
      end
    end)

    start_supervised!(Presence)
    start_supervised!(SipServers.child_spec(:sip_servers, %{"keepalive_interval" => 1}))

    path = Path.join(System.tmp_dir!(), "kelix-ext-#{System.unique_integer([:positive])}.json")
    on_exit(fn -> File.rm_rf!(path) end)
    start_supervised!(Queue.child_spec(:queue, %{"queue_file" => path, "poll_ms" => 50}))

    %{path: path}
  end

  # ── helpers ──────────────────────────────────────────────────────────────────

  defp proxy_uri(name), do: "sip:#{name}.example.net;unittest=#{name}"

  defp proxy!(name, opts \\ []) do
    tp = SIP.Transport.Selector.select_transport(proxy_uri(name)).tp_pid
    :ok = SIP.Test.Transport.Mockup.set_peer(tp, SIP.Test.Peers.Manual, opts)
    :ok = SIP.Test.Transport.Mockup.attach_probe(tp)
    tp
  end

  defp create_queue(slug, extra \\ %{}) do
    {:ok, _} =
      Queue.handle_control(
        "create",
        Map.merge(%{"domain" => @acd_domain, "slug" => slug}, extra)
      )
  end

  defp create_proxy(slug, extra \\ %{}) do
    args =
      Map.merge(
        %{
          "domain" => @acd_domain,
          "slug" => slug,
          "type" => "sip-proxy",
          "primary_uri" => proxy_uri(slug),
          "ext_domain" => @partner,
          "send_keepalive" => "false",
          "probe_remote_aors" => "true",
          "probe_interval" => "1"
        },
        extra
      )

    {:ok, _} = SipServers.handle_control("server.create", args)
    :ok
  end

  defp add_member(key, aor, extra \\ %{}) do
    {_domain, slug} = key

    {:ok, _} =
      Queue.handle_control(
        "member add",
        Map.merge(%{"domain" => @acd_domain, "slug" => slug, "aor" => aor}, extra)
      )
  end

  defp aor_list(slug) do
    {:ok, rows} =
      SipServers.handle_control("aor.list", %{"domain" => @acd_domain, "slug" => slug})

    Map.new(rows, &{&1.aor, &1.state})
  end

  defp show(slug) do
    {:ok, row} = Queue.handle_control("show", %{"domain" => @acd_domain, "slug" => slug})
    row
  end

  defp launched_watchers do
    for {_id, _pid, route, args} <- :ets.tab2list(@pool_table) do
      {route, args}
    end
  end

  # Report the presence of `user` on the ACD domain, as the proxy's reporters
  # do — the probes under :"sip_servers:<slug>", the dialog watcher under
  # :"sip_servers:<slug>:dialog".
  defp report(user, source, doc) do
    Presence.report(@acd_domain, user, source, doc)
  end

  defp open_doc(user), do: SIP.Presence.Doc.new("sip:#{user}@#{@acd_domain}", :open)

  defp on_the_phone_doc(user),
    do: SIP.Presence.Doc.new("sip:#{user}@#{@acd_domain}", :open, activity: :on_the_phone)

  # ── E1 — the member model and the control ───────────────────────────────────

  describe "declaring an external member (E1)" do
    test "the proxies are rendered, persisted, and restored" do
      create_queue("support")
      proxy!( "pbx1")
      create_proxy("pbx1")

      add_member(@support, "alice@#{@partner}", %{
        "ext_proxy1" => "pbx1",
        "ext_proxy2" => "pbx2"
      })

      assert [%{aor: "alice@#{@partner}", ext_proxy1: "pbx1", ext_proxy2: "pbx2"}] =
               show("support").members

      # the state file carries the two slugs
      path = :sys.get_state(Queue).file
      body = File.read!(path)
      assert body =~ "ext_proxy1"
      assert body =~ "pbx2"

      # and a restart brings them back
      stop_supervised!(Queue)
      start_supervised!(Queue.child_spec(:queue, %{"queue_file" => path, "poll_ms" => 50}))

      assert [%{ext_proxy1: "pbx1", ext_proxy2: "pbx2"}] = show("support").members
    end

    test "an external member may live on a domain this node does not serve" do
      create_queue("support")
      # partner.net is not in the served domains: a LOCAL member there is refused
      assert {:error, :unknown_domain} =
               Queue.handle_control("member add", %{
                 "domain" => @acd_domain,
                 "slug" => "support",
                 "aor" => "bob@#{@partner}"
               })

      # an external one is accepted
      assert {:ok, _} =
               Queue.handle_control("member add", %{
                 "domain" => @acd_domain,
                 "slug" => "support",
                 "aor" => "bob@#{@partner}",
                 "ext_proxy1" => "pbx1"
               })
    end

    test "a proxy slug that is not a slug is refused" do
      create_queue("support")

      assert {:error, message} =
               Queue.handle_control("member add", %{
                 "domain" => @acd_domain,
                 "slug" => "support",
                 "aor" => "alice@#{@partner}",
                 "ext_proxy1" => "Bad Slug!"
               })

      assert message =~ "ext_proxy1"
    end

    test "a local member is unchanged" do
      create_queue("support")
      add_member(@support, "bob@#{@domain}")

      assert [%{aor: "bob@#{@domain}", ext_proxy1: nil, ext_proxy2: nil}] = show("support").members
      assert until!(fn -> Agents.member("bob@#{@domain}") != nil end)
      assert Agents.member("bob@#{@domain}").external == nil
    end
  end

  # ── E1/E5 — the invalid reason, computed at the sync ─────────────────────────

  describe "the invalid reason (E1, E5)" do
    test "a member whose proxy names no server is added, and invalid" do
      create_queue("support")
      add_member(@support, "alice@#{@partner}", %{"ext_proxy1" => "ghost"})

      assert until!(fn -> Agents.member("alice@#{@partner}") != nil end)

      assert until!(fn ->
               case Agents.member("alice@#{@partner}") do
                 %{invalid: reason} when is_binary(reason) -> reason =~ "ghost"
                 _ -> false
               end
             end)

      assert Agents.state("alice@#{@partner}") == :invalid
    end

    test "a proxy of the wrong type makes the member invalid" do
      create_queue("support")

      {:ok, _} =
        SipServers.handle_control("server.create", %{
          "domain" => @acd_domain,
          "slug" => "apps1",
          "type" => "sip-appsrv",
          "primary_uri" => "sip:apps.example.net;unittest=apps1"
        })

      add_member(@support, "alice@#{@partner}", %{"ext_proxy1" => "apps1"})

      assert until!(fn ->
               case Agents.member("alice@#{@partner}") do
                 %{invalid: reason} when is_binary(reason) -> reason =~ "sip-appsrv"
                 _ -> false
               end
             end)
    end

    test "a proxy not claiming the AOR's domain makes the member invalid" do
      create_queue("support")
      proxy!("pbx1")
      create_proxy("pbx1", %{"ext_domain" => "other.net"})

      add_member(@support, "alice@#{@partner}", %{"ext_proxy1" => "pbx1"})

      assert until!(fn ->
               case Agents.member("alice@#{@partner}") do
                 %{invalid: reason} when is_binary(reason) -> reason =~ @partner
                 _ -> false
               end
             end)
    end

    test "a proxy created afterwards makes the member valid by itself" do
      create_queue("support")
      add_member(@support, "alice@#{@partner}", %{"ext_proxy1" => "pbx1"})

      assert until!(fn ->
               match?(%{invalid: reason} when is_binary(reason),
                 Agents.member("alice@#{@partner}"))
             end)

      proxy!("pbx1")
      create_proxy("pbx1")

      assert until!(fn -> Agents.member("alice@#{@partner}").invalid == nil end)
      # valid, but nothing reported yet: absent, not invalid
      assert Agents.state("alice@#{@partner}") == :absent
    end

    test "deleting the proxy makes the member invalid again, and recreating it heals it" do
      create_queue("support")
      proxy!("pbx1")
      create_proxy("pbx1")
      add_member(@support, "alice@#{@partner}", %{"ext_proxy1" => "pbx1"})

      assert until!(fn -> Agents.member("alice@#{@partner}").invalid == nil end)

      {:ok, _} =
        SipServers.handle_control("server.delete", %{
          "domain" => @acd_domain,
          "slug" => "pbx1"
        })

      assert until!(fn ->
               match?(%{invalid: reason} when is_binary(reason),
                 Agents.member("alice@#{@partner}"))
             end)

      # the member is never removed automatically
      assert [%{aor: "alice@#{@partner}"}] = show("support").members

      proxy!("pbx1")
      create_proxy("pbx1")

      assert until!(fn -> Agents.member("alice@#{@partner}").invalid == nil end)
    end
  end

  # ── E4 — the AOR attachment ──────────────────────────────────────────────────

  describe "the AOR attachment (E4)" do
    test "member add attache l'AOR au proxy, member rm le détache" do
      create_queue("support")
      proxy!("pbx1")
      create_proxy("pbx1")

      add_member(@support, "alice@#{@partner}", %{"ext_proxy1" => "pbx1"})

      assert until!(fn -> Map.has_key?(aor_list("pbx1"), "alice@#{@partner}") end)

      {:ok, _} =
        Queue.handle_control("member rm", %{
          "domain" => @acd_domain,
          "slug" => "support",
          "aor" => "alice@#{@partner}"
        })

      assert until!(fn -> aor_list("pbx1") == %{} end)
    end

    test "two queues sharing the proxy: the AOR goes only at the last removal" do
      create_queue("support")
      create_queue("sales")
      proxy!("pbx1")
      create_proxy("pbx1")

      add_member(@support, "alice@#{@partner}", %{"ext_proxy1" => "pbx1"})
      add_member(@sales, "alice@#{@partner}", %{"ext_proxy1" => "pbx1"})

      assert until!(fn -> Map.has_key?(aor_list("pbx1"), "alice@#{@partner}") end)

      {:ok, _} =
        Queue.handle_control("member rm", %{
          "domain" => @acd_domain,
          "slug" => "support",
          "aor" => "alice@#{@partner}"
        })

      # still referenced by sales: the AOR stays
      Process.sleep(300)
      assert Map.has_key?(aor_list("pbx1"), "alice@#{@partner}")

      {:ok, _} =
        Queue.handle_control("member rm", %{
          "domain" => @acd_domain,
          "slug" => "sales",
          "aor" => "alice@#{@partner}"
        })

      assert until!(fn -> aor_list("pbx1") == %{} end)
    end
  end

  # ── member update — editing an agent's own fields ───────────────────────────

  describe "member update" do
    test "the fields not given are kept, an empty ext_proxy clears it" do
      create_queue("support")
      proxy!("pbx1")
      create_proxy("pbx1")
      proxy!("pbx2")
      create_proxy("pbx2", %{"ext_domain" => "other.net"})

      add_member(@support, "alice@#{@partner}", %{
        "autologin" => "true",
        "ext_proxy1" => "pbx1",
        "ext_proxy2" => "pbx2"
      })

      # absent keys keep the current values
      assert {:ok, _} =
               Queue.handle_control("member update", %{
                 "domain" => @acd_domain,
                 "slug" => "support",
                 "aor" => "alice@#{@partner}",
                 "autologin" => "false"
               })

      assert [%{autologin: false, ext_proxy1: "pbx1", ext_proxy2: "pbx2"}] =
               show("support").members

      # an empty ext_proxy2 clears it
      assert {:ok, _} =
               Queue.handle_control("member update", %{
                 "domain" => @acd_domain,
                 "slug" => "support",
                 "aor" => "alice@#{@partner}",
                 "ext_proxy2" => ""
               })

      assert [%{ext_proxy1: "pbx1", ext_proxy2: nil}] = show("support").members

      # and the state file carries the change
      path = :sys.get_state(Queue).file
      assert File.read!(path) =~ ~r/"ext_proxy2":\s*null/
    end

    test "changing the proxy moves the AOR attachment and re-computes invalid" do
      create_queue("support")
      proxy!("pbx1")
      create_proxy("pbx1")
      proxy!("pbx2")
      # pbx2 claims another remote domain: it cannot cover partner.net
      create_proxy("pbx2", %{"ext_domain" => "other.net"})

      add_member(@support, "alice@#{@partner}", %{"ext_proxy1" => "pbx1"})
      assert until!(fn -> Map.has_key?(aor_list("pbx1"), "alice@#{@partner}") end)
      assert until!(fn -> Agents.state("alice@#{@partner}") != :invalid end)

      assert {:ok, _} =
               Queue.handle_control("member update", %{
                 "domain" => @acd_domain,
                 "slug" => "support",
                 "aor" => "alice@#{@partner}",
                 "ext_proxy1" => "pbx2"
               })

      # the AOR moves to the new proxy, and the member is invalid there
      assert until!(fn -> aor_list("pbx1") == %{} end)
      assert until!(fn -> Map.has_key?(aor_list("pbx2"), "alice@#{@partner}") end)
      assert until!(fn -> Agents.state("alice@#{@partner}") == :invalid end)

      # back to pbx1: valid again, and the AOR follows
      assert {:ok, _} =
               Queue.handle_control("member update", %{
                 "domain" => @acd_domain,
                 "slug" => "support",
                 "aor" => "alice@#{@partner}",
                 "ext_proxy1" => "pbx1"
               })

      assert until!(fn -> aor_list("pbx2") == %{} end)
      assert until!(fn -> Map.has_key?(aor_list("pbx1"), "alice@#{@partner}") end)
      assert until!(fn -> Agents.state("alice@#{@partner}") != :invalid end)
    end

    test "a local member becomes external, and external again local" do
      create_queue("support")
      proxy!("pbx1")
      create_proxy("pbx1")
      add_member(@support, "bob@#{@domain}")

      assert {:ok, _} =
               Queue.handle_control("member update", %{
                 "domain" => @acd_domain,
                 "slug" => "support",
                 "aor" => "bob@#{@domain}",
                 "ext_proxy1" => "pbx1"
               })

      assert [%{aor: "bob@#{@domain}", ext_proxy1: "pbx1"}] = show("support").members
      assert until!(fn -> Map.has_key?(aor_list("pbx1"), "bob@#{@domain}") end)

      assert {:ok, _} =
               Queue.handle_control("member update", %{
                 "domain" => @acd_domain,
                 "slug" => "support",
                 "aor" => "bob@#{@domain}",
                 "ext_proxy1" => ""
               })

      assert [%{aor: "bob@#{@domain}", ext_proxy1: nil}] = show("support").members
      assert until!(fn -> aor_list("pbx1") == %{} end)
    end

    test "an unknown member is not_found, a bad slug is refused" do
      create_queue("support")
      add_member(@support, "alice@#{@partner}", %{"ext_proxy1" => "pbx1"})

      assert {:error, :not_found} =
               Queue.handle_control("member update", %{
                 "domain" => @acd_domain,
                 "slug" => "support",
                 "aor" => "bob@#{@partner}",
                 "ext_proxy1" => "pbx2"
               })

      assert {:error, message} =
               Queue.handle_control("member update", %{
                 "domain" => @acd_domain,
                 "slug" => "support",
                 "aor" => "alice@#{@partner}",
                 "ext_proxy1" => "Bad Slug!"
               })

      assert message =~ "ext_proxy1"
      # the refused update changed nothing
      assert [%{ext_proxy1: "pbx1"}] = show("support").members
    end

    test "Member.update keeps the AOR and the autopause flag" do
      member = %Kelix.Mod.Queue.Member{
        aor: "alice@#{@partner}",
        autopaused: true,
        autologin: true,
        ext_proxy1: "pbx1"
      }

      assert {:ok, updated} =
               Kelix.Mod.Queue.Member.update(member, %{
                 "autologin" => "false",
                 "ext_proxy1" => "pbx2"
               })

      assert updated == %{member | autologin: false, ext_proxy1: "pbx2"}
    end
  end

  # ── E3 — the watchers ────────────────────────────────────────────────────────

  describe "the remote watchers (E3)" do
    test "one instance per (proxy, AOR, package), launched with the stamped target" do
      create_queue("support")
      proxy!("pbx1")
      create_proxy("pbx1")
      add_member(@support, "alice@#{@partner}", %{"ext_proxy1" => "pbx1"})

      assert until!(fn -> length(launched_watchers()) == 2 end)

      for {route, args} <- launched_watchers() do
        assert route.script == "watch-remote-aor.exs"
        assert route.domain == @acd_domain
        assert args["slug"] == "pbx1"
        assert args["aor"] == "alice@#{@partner}"
        assert args["user"] == "alice"
        assert args["domain"] == @acd_domain
        assert args["package"] in ["presence", "dialog"]
        # the R-URI stays the AOR, stamped on the proxy's resolved hop
        assert %SIP.Uri{userpart: "alice", domain: @partner} = args["target"]
        assert is_tuple(args["target"].destip)
      end

      assert Enum.map(launched_watchers(), fn {_r, a} -> a["package"] end) |> Enum.sort() ==
               ["dialog", "presence"]
    end

    test "removing the member stops the watchers" do
      create_queue("support")
      proxy!("pbx1")
      create_proxy("pbx1")
      add_member(@support, "alice@#{@partner}", %{"ext_proxy1" => "pbx1"})

      assert until!(fn -> length(launched_watchers()) == 2 end)

      {:ok, _} =
        Queue.handle_control("member rm", %{
          "domain" => @acd_domain,
          "slug" => "support",
          "aor" => "alice@#{@partner}"
        })

      assert until!(fn -> launched_watchers() == [] end)
    end

    test "deleting the proxy stops the watchers" do
      create_queue("support")
      proxy!("pbx1")
      create_proxy("pbx1")
      add_member(@support, "alice@#{@partner}", %{"ext_proxy1" => "pbx1"})

      assert until!(fn -> length(launched_watchers()) == 2 end)

      {:ok, _} =
        SipServers.handle_control("server.delete", %{"domain" => @acd_domain, "slug" => "pbx1"})

      assert until!(fn -> launched_watchers() == [] end)
    end
  end

  # ── E5 — the reading side ────────────────────────────────────────────────────

  describe "reading an external member (E5)" do
    test "absent, then available, then on_call on the on-the-phone activity, then available" do
      create_queue("support")
      proxy!("pbx1")
      create_proxy("pbx1")
      add_member(@support, "alice@#{@partner}", %{"ext_proxy1" => "pbx1"})

      aor = "alice@#{@partner}"
      assert until!(fn -> Agents.member(aor) != nil end)
      assert Agents.state(aor) == :absent

      # the proxy reports the AOR open on the queue's domain, under its source
      report("alice", :"sip_servers:pbx1", open_doc("alice"))
      assert until!(fn -> Agents.state(aor) == :available end)

      # the row carries the external reading and the login follows the probe
      assert %{external: @acd_domain, logged_in: true, present: true} = Agents.member(aor)

      # the dialog watcher reports the on-the-phone activity
      report("alice", :"sip_servers:pbx1:dialog", on_the_phone_doc("alice"))
      assert until!(fn -> Agents.state(aor) == :on_call end)

      # the call ends: the dialog watcher withdraws, the probe's report shows through
      report("alice", :"sip_servers:pbx1:dialog", nil)
      assert until!(fn -> Agents.state(aor) == :available end)

      # the proxy reports closed: absent again
      report("alice", :"sip_servers:pbx1", SIP.Presence.Doc.new("sip:alice@#{@acd_domain}", :closed))
      assert until!(fn -> Agents.state(aor) == :absent end)
    end

    test "the live row renders the proxies and the invalid state" do
      create_queue("support")
      add_member(@support, "alice@#{@partner}", %{"ext_proxy1" => "ghost"})

      assert until!(fn ->
               match?(%{invalid: reason} when is_binary(reason), Agents.member("alice@#{@partner}"))
             end)

      {:ok, %{queues: [row]}} = Queue.subscribe_queues(self(), @acd_domain)

      assert [%{aor: "alice@#{@partner}", ext_proxy1: "ghost", state: :invalid}] = row.members
    end
  end

  # ── E2 — the per-slug source ─────────────────────────────────────────────────

  describe "the per-slug source (E2)" do
    test "the probes report under the proxy's own source" do
      proxy!("pbx1")
      create_proxy("pbx1")

      {:ok, _} =
        SipServers.handle_control("aor.add", %{
          "domain" => @acd_domain,
          "slug" => "pbx1",
          "aor" => "alice@#{@partner}"
        })

      # the mockup answers every OPTIONS 200: the probe says open, under the
      # source that names the proxy
      assert until!(fn ->
               case Presence.presentity(@acd_domain, "alice") do
                 %{status: "open", states: states} ->
                   Enum.any?(states, fn s ->
                     s.source == "sip_servers:pbx1" and s.status == "open"
                   end)

                 _ ->
                   false
               end
             end)

      # and aor.list is unchanged
      assert until!(fn -> aor_list("pbx1") == %{"alice@#{@partner}" => "open"} end)
    end
  end

  # ── E6 — the call target ─────────────────────────────────────────────────────

  describe "the call target (E6)" do
    test "proxy_target stamps the AOR on the proxy's resolved hop" do
      proxy!("pbx1")
      create_proxy("pbx1")

      assert until!(fn ->
               match?({:ok, %SIP.Uri{}}, SipServers.proxy_target(@acd_domain, "pbx1", "alice@#{@partner}"))
             end)

      assert {:ok, target} = SipServers.proxy_target(@acd_domain, "pbx1", "alice@#{@partner}")
      assert target.userpart == "alice"
      assert target.domain == @partner
      assert is_tuple(target.destip)

      assert {:error, :not_found} = SipServers.proxy_target(@acd_domain, "ghost", "alice@#{@partner}")
    end

    test "the queue server calls an external member through the proxy, aor: nil on the leg" do
      create_queue("support")
      proxy!("pbx1")
      create_proxy("pbx1")
      add_member(@support, "alice@#{@partner}", %{"ext_proxy1" => "pbx1"})

      aor = "alice@#{@partner}"
      assert until!(fn -> Agents.member(aor) != nil end)

      # the proxy reports the agent open: available
      report("alice", :"sip_servers:pbx1", open_doc("alice"))
      assert until!(fn -> Agents.state(aor) == :available end)

      call = make_ref()

      assert {:ok, rung, opts} =
               Queue.next_target(@support, call, %{method: :INVITE, callid: "ext-1"})

      # the R-URI is the agent's AOR, the destination is the proxy's
      assert rung.userpart == "alice"
      assert rung.domain == @partner
      assert is_tuple(rung.destip)
      assert opts[:aor] == nil
      assert opts[:ring_timeout] == 15_000
      assert Agents.reserved?(aor)

      assert :ok = Queue.attempt_ended(@support, call, {:no_answer, rung})
      refute Agents.reserved?(aor)
    end

    # Since 1.10.2-2 the framework reports {:answered, uri} live and the
    # answer releases the reservation. An external member's dialogs are always
    # empty — its occupancy is the on-the-phone activity its proxy reports —
    # so without the on_phone? check of available_agents the agent would be
    # offered a second call while on the first.
    test "an external member on the phone is not offered a second call" do
      create_queue("support")
      proxy!("pbx1")
      create_proxy("pbx1")
      add_member(@support, "alice@#{@partner}", %{"ext_proxy1" => "pbx1"})

      aor = "alice@#{@partner}"
      assert until!(fn -> Agents.member(aor) != nil end)

      report("alice", :"sip_servers:pbx1", open_doc("alice"))
      assert until!(fn -> Agents.state(aor) == :available end)

      call1 = make_ref()

      assert {:ok, rung, _opts} =
               Queue.next_target(@support, call1, %{method: :INVITE, callid: "ext-5"})

      # the agent answers: the reservation goes, as the live framework now
      # reports {:answered, uri} at the 2xx
      assert :ok = Queue.attempt_ended(@support, call1, {:answered, rung})
      refute Agents.reserved?(aor)

      # the proxy's dialog watcher reports the agent on the phone
      report("alice", :"sip_servers:pbx1:dialog", on_the_phone_doc("alice"))
      assert until!(fn -> Agents.state(aor) == :on_call end)

      # a second call is not offered to her
      call2 = make_ref()
      assert {:wait, _} = Queue.next_target(@support, call2, %{method: :INVITE, callid: "ext-6"})
      refute Agents.reserved?(aor)

      # the call ends: the watcher withdraws, the agent is offered again
      report("alice", :"sip_servers:pbx1:dialog", nil)
      assert until!(fn -> Agents.state(aor) == :available end)

      assert {:ok, _rung, _opts} =
               Queue.next_target(@support, call2, %{method: :INVITE, callid: "ext-6"})

      assert Agents.reserved?(aor)
    end

    test "ext_proxy2 is the fallback when the first proxy names no server" do
      create_queue("support")
      proxy!("pbx2")
      create_proxy("pbx2")

      # ext_proxy1 names no server; ext_proxy2 covers the AOR's domain: the
      # member is valid through the fallback (two proxies cannot both claim
      # one domain — the sip_servers no_conflict rule — so the fallback is
      # what carries the coverage)
      add_member(@support, "alice@#{@partner}", %{
        "ext_proxy1" => "ghost",
        "ext_proxy2" => "pbx2"
      })

      aor = "alice@#{@partner}"
      assert until!(fn -> Agents.member(aor) != nil end)
      assert until!(fn -> Agents.member(aor).invalid == nil end)

      report("alice", :"sip_servers:pbx2", open_doc("alice"))
      assert until!(fn -> Agents.state(aor) == :available end)

      call = make_ref()

      assert {:ok, rung, opts} =
               Queue.next_target(@support, call, %{method: :INVITE, callid: "ext-2"})

      # the rung goes through pbx2, the fallback
      assert {:ok, via2} = SipServers.proxy_target(@acd_domain, "pbx2", aor)
      assert rung.destip == via2.destip
      assert rung.userpart == "alice"
      assert rung.domain == @partner
      assert opts[:aor] == nil

      assert :ok = Queue.attempt_ended(@support, call, {:no_answer, rung})
    end

    test "a proxy unreachable makes the queue try the next one" do
      create_queue("support")

      # pbx1 covers the domain but its only URI answers 503 to the keepalives:
      # known down, so proxy_target has no hop through it. pbx2 cannot also
      # claim partner.net (no_conflict), so this test only proves the skip:
      # with pbx1 the only covering proxy and it down, the agent is skipped.
      proxy!("pbx1", options_code: 503)

      create_proxy("pbx1", %{
        "send_keepalive" => "true",
        "probe_remote_aors" => "false"
      })

      add_member(@support, "alice@#{@partner}", %{"ext_proxy1" => "pbx1"})

      aor = "alice@#{@partner}"
      assert until!(fn -> Agents.member(aor) != nil end)
      assert until!(fn -> Agents.member(aor).invalid == nil end)

      assert until!(fn ->
               SipServers.proxy_target(@acd_domain, "pbx1", aor) ==
                 {:error, :no_reachable_uri}
             end)

      report("alice", :"sip_servers:pbx1", open_doc("alice"))
      assert until!(fn -> Agents.state(aor) == :available end)

      call = make_ref()
      assert {:wait, _} = Queue.next_target(@support, call, %{method: :INVITE, callid: "ext-4"})
      refute Agents.reserved?(aor)
    end

    test "a proxy deleted between two attempts: the agent is skipped for the call" do
      create_queue("support")
      proxy!("pbx1")
      create_proxy("pbx1")
      add_member(@support, "alice@#{@partner}", %{"ext_proxy1" => "pbx1"})

      aor = "alice@#{@partner}"
      assert until!(fn -> Agents.member(aor) != nil end)
      report("alice", :"sip_servers:pbx1", open_doc("alice"))
      assert until!(fn -> Agents.state(aor) == :available end)

      # the proxy is deleted: the member turns invalid, and is not offered
      {:ok, _} =
        SipServers.handle_control("server.delete", %{"domain" => @acd_domain, "slug" => "pbx1"})

      assert until!(fn -> Agents.state(aor) == :invalid end)

      call = make_ref()
      assert {:wait, _} = Queue.next_target(@support, call, %{method: :INVITE, callid: "ext-3"})
      refute Agents.reserved?(aor)
    end
  end
end
