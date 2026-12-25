defmodule Kelix.Mod.QueueTest do
  @moduledoc """
  The queue object (design `docs/design/DESIGN-ACD.md`, lot A2 of
  `docs/design/acd-plan.md`): what an operator may declare, the members, the
  state file, the domain rules, and what a restart brings back.
  """
  use ExUnit.Case, async: false

  alias Kelix.Mod.Queue
  alias Kelix.Mod.Queue.{Agents, Definition, Member, Store}

  @domain "example.com"
  @acd_domain "acd.example.com"

  # The domains the node serves: a queue lives on an ACD domain, a member on a
  # users' domain.
  setup_all do
    toml = Path.join(System.tmp_dir!(), "queue_domains.toml")

    File.write!(toml, """
    [[domain]]
    name = "example.com"
    aliases = ["alias.example"]

    [[domain]]
    name = "acd.example.com"

    [[domain]]
    name = "other.com"
    """)

    :ok = Kelix.Domains.reload(toml)

    on_exit(fn ->
      empty = Path.join(System.tmp_dir!(), "queue_domains_empty.toml")
      File.write!(empty, "")
      _ = Kelix.Domains.reload(empty)
      File.rm(toml)
    end)

    :ok
  end

  setup context do
    path = Path.join(System.tmp_dir!(), "kelix-queues-#{System.unique_integer([:positive])}.json")

    on_exit(fn -> File.rm_rf!(path) end)
    if body = context[:content], do: File.write!(path, body)

    start_supervised!(Queue.child_spec(:queue, %{"queue_file" => path}))
    %{path: path}
  end

  defp control(command, args), do: Queue.handle_control(command, args)

  defp create(args), do: control("create", Map.put_new(args, "domain", @acd_domain))

  defp support(extra \\ %{}), do: create(Map.merge(%{"slug" => "support"}, extra))

  defp restart() do
    path = :sys.get_state(Queue).file
    stop_supervised!(Queue)
    start_supervised!(Queue.child_spec(:queue, %{"queue_file" => path}))
  end

  describe "declaring a queue" do
    test "a queue with the defaults filled in" do
      assert {:ok, q} = support()
      assert q.domain == @acd_domain
      assert q.slug == "support"
      assert q.strategy == "longest_idle"
      assert q.ring_timeout == 15
      assert q.wrapup == 0
      assert q.max_wait == 0
      assert q.join_empty == false
      assert q.retry == 5
      assert q.autopause == false
      assert q.announce == 0
      assert q.members == []
    end

    test "kelictl values are strings, and read as the API's" do
      assert {:ok, q} =
               support(%{
                 "strategy" => "round_robin",
                 "ring_timeout" => "20",
                 "join_empty" => "true",
                 "announce" => "30"
               })

      assert q.strategy == "round_robin"
      assert q.ring_timeout == 20
      assert q.join_empty == true
      assert q.announce == 30
    end

    test "an unknown strategy or slug is refused" do
      assert {:error, msg} = support(%{"strategy" => "sideways"})
      assert msg =~ "strategy"

      assert {:error, msg} = support(%{"slug" => "Not A Slug!"})
      assert msg =~ "slug"
    end

    test "a queue on a domain the node does not serve is refused" do
      assert {:error, :unknown_domain} = create(%{"slug" => "x", "domain" => "nope.com"})
    end

    test "two queues of one domain need distinct slugs" do
      {:ok, _} = support()
      assert {:error, :exists} = support()
    end

    test "update keeps the fields not given; delete removes the queue" do
      {:ok, _} = support()

      assert {:ok, q} =
               control("update", %{
                 "domain" => @acd_domain,
                 "slug" => "support",
                 "wrapup" => "10"
               })

      assert q.wrapup == 10
      assert q.ring_timeout == 15

      assert {:error, :not_found} =
               control("update", %{
                 "domain" => @acd_domain,
                 "slug" => "ghost",
                 "wrapup" => "10"
               })

      assert {:ok, %{deleted: true}} =
               control("delete", %{"domain" => @acd_domain, "slug" => "support"})

      assert {:error, :not_found} =
               control("show", %{"domain" => @acd_domain, "slug" => "support"})
    end
  end

  describe "members" do
    setup do
      {:ok, _} = support()
      :ok
    end

    test "add and remove a member; the member's domain must be served" do
      add = %{"domain" => @acd_domain, "slug" => "support", "aor" => "alice@example.com"}

      assert {:ok, q} = control("member add", add)
      assert [%{aor: "alice@example.com", autopaused: false}] = q.members

      assert {:error, :exists} = control("member add", add)
      assert {:error, :unknown_domain} = control("member add", %{add | "aor" => "alice@nope.com"})

      assert {:error, msg} = control("member add", %{add | "aor" => "alice"})
      assert msg =~ "aor"

      assert {:error, :not_found} =
               control("member add", %{
                 "domain" => @acd_domain,
                 "slug" => "ghost",
                 "aor" => "alice@example.com"
               })

      rm = %{"domain" => @acd_domain, "slug" => "support", "aor" => "alice@example.com"}
      assert {:ok, q} = control("member rm", rm)
      assert q.members == []
      assert {:error, :not_found} = control("member rm", rm)
    end

    test "scheme, domain alias and nominal name identify the same member" do
      alias_add = %{
        "domain" => @acd_domain,
        "slug" => "support",
        "aor" => "alice@alias.example"
      }

      assert {:ok, q} = control("member add", alias_add)
      assert [%{aor: "alice@example.com"}] = q.members
      assert %{aor: "alice@example.com"} = Agents.member("alice@alias.example")
      assert %{aor: "alice@example.com"} = Agents.member("sip:alice@alias.example")
      assert Enum.count(Agents.members(), &(&1.aor == "alice@example.com")) == 1

      spellings = [
        "alice@example.com",
        "sip:alice@alias.example",
        "SIP:alice@alias.example",
        "Sip:alice@example.com",
        "sip:sip:alice@example.com"
      ]

      Enum.each(spellings, fn spelling ->
        normalized = Agents.normalize(spelling)
        assert normalized == "alice@example.com"
        assert Agents.normalize(normalized) == normalized
        assert %{aor: "alice@example.com"} = Agents.member(spelling)

        assert {:error, :exists} =
                 control("member add", %{alias_add | "aor" => spelling})
      end)

      for invalid <- ["sip:@example.com", "@example.com", "sip:"] do
        assert {:error, message} = control("member add", %{alias_add | "aor" => invalid})
        assert message =~ "aor"
      end

      assert {:ok, q} =
               control("member rm", %{alias_add | "aor" => "alice@alias.example"})

      assert q.members == []
    end

    test "the autologin flag: register = login when true, login by SUBSCRIBE when false (the default)" do
      add = %{"domain" => @acd_domain, "slug" => "support", "aor" => "alice@example.com"}

      # no flag: login by SUBSCRIBE
      assert {:ok, q} = control("member add", add)
      assert [%{aor: "alice@example.com", autologin: false}] = q.members

      # kelictl's strings and the API's booleans are read the same
      assert {:ok, _} = control("create", %{"domain" => @acd_domain, "slug" => "sales"})

      assert {:ok, q} =
               control("member add", %{
                 "domain" => @acd_domain,
                 "slug" => "sales",
                 "aor" => "alice@example.com",
                 "autologin" => "true"
               })

      assert [%{aor: "alice@example.com", autologin: true}] = q.members

      assert {:ok, q} =
               control("member add", %{
                 "domain" => @acd_domain,
                 "slug" => "sales",
                 "aor" => "bob@example.com",
                 "autologin" => true
               })

      assert [
               %{aor: "alice@example.com", autologin: true},
               %{aor: "bob@example.com", autologin: true}
             ] =
               Enum.sort_by(q.members, & &1.aor)

      # a value that is not a boolean is refused
      assert {:error, msg} =
               control("member add", %{
                 "domain" => @acd_domain,
                 "slug" => "sales",
                 "aor" => "carol@example.com",
                 "autologin" => "yes"
               })

      assert msg =~ "autologin"
    end

    test "the webrtc flag: true by default, false declares a device that never does WebRTC" do
      add = %{"domain" => @acd_domain, "slug" => "support", "aor" => "alice@example.com"}

      # no flag: the device is presumed to do WebRTC
      assert {:ok, q} = control("member add", add)
      assert [%{aor: "alice@example.com", webrtc: true}] = q.members

      # kelictl's strings and the API's booleans are read the same
      assert {:ok, _} = control("create", %{"domain" => @acd_domain, "slug" => "sales"})

      assert {:ok, q} =
               control("member add", %{
                 "domain" => @acd_domain,
                 "slug" => "sales",
                 "aor" => "alice@example.com",
                 "webrtc" => "false"
               })

      assert [%{aor: "alice@example.com", webrtc: false}] = q.members

      assert {:ok, q} =
               control("member add", %{
                 "domain" => @acd_domain,
                 "slug" => "sales",
                 "aor" => "bob@example.com",
                 "webrtc" => false
               })

      assert [
               %{aor: "alice@example.com", webrtc: false},
               %{aor: "bob@example.com", webrtc: false}
             ] = Enum.sort_by(q.members, & &1.aor)

      # a value that is not a boolean is refused
      assert {:error, msg} =
               control("member add", %{
                 "domain" => @acd_domain,
                 "slug" => "sales",
                 "aor" => "carol@example.com",
                 "webrtc" => "yes"
               })

      assert msg =~ "webrtc"

      # member update changes the flag; an absent key keeps it
      assert {:ok, q} =
               control("member update", %{
                 "domain" => @acd_domain,
                 "slug" => "sales",
                 "aor" => "alice@example.com",
                 "webrtc" => "true"
               })

      assert [
               %{aor: "alice@example.com", webrtc: true},
               %{aor: "bob@example.com", webrtc: false}
             ] = Enum.sort_by(q.members, & &1.aor)

      assert {:ok, q} =
               control("member update", %{
                 "domain" => @acd_domain,
                 "slug" => "sales",
                 "aor" => "bob@example.com",
                 "autologin" => "true"
               })

      assert [%{aor: "bob@example.com", webrtc: false, autologin: true}] =
               Enum.filter(q.members, &(&1.aor == "bob@example.com"))
    end
  end

  describe "the queue follows its domain" do
    test "a deleted ACD domain takes its queues; a deleted users' domain takes its members" do
      {:ok, _} = support()
      {:ok, _} = create(%{"slug" => "sales"})

      add = fn aor ->
        control("member add", %{"domain" => @acd_domain, "slug" => "support", "aor" => aor})
      end

      {:ok, _} = add.("alice@example.com")
      {:ok, _} = add.("bob@other.com")

      # the users' domain goes: alice leaves every queue, the queues stay
      assert {:ok, %{queues: 0, members: 1}} = Queue.purge_domain(@domain)

      assert {:ok, q} = control("show", %{"domain" => @acd_domain, "slug" => "support"})
      assert [%{aor: "bob@other.com"}] = q.members

      # the ACD domain goes: its queues go with it
      assert {:ok, %{queues: 2, members: 0}} = Queue.purge_domain(@acd_domain)
      assert [] = Queue.queues()
    end
  end

  describe "validate_config/1" do
    test "refuses unknown keys and bad values" do
      assert {:error, msg} = Queue.validate_config(%{"queue_file" => "/tmp/q.json", "bogus" => 1})
      assert msg =~ "bogus"
      assert {:error, _} = Queue.validate_config(%{"poll_ms" => 0})
      assert {:error, _} = Queue.validate_config(%{"poll_ms" => "soon"})
      assert {:error, _} = Queue.validate_config(%{"queue_file" => 42})
      assert {:error, _} = Queue.validate_config("nope")
    end

    test "accepts a valid block when registrar, presence and dialog_state are loaded" do
      for {name, module} <- [
            {"registrar", Kelix.Mod.Registrar},
            {"presence", Kelix.Mod.Presence},
            {"dialog_state", Kelix.Mod.DialogState}
          ] do
        Kelix.ModuleRegistry.register(name, module, %{})
      end

      on_exit(fn ->
        for name <- ["registrar", "presence", "dialog_state"],
            do: Kelix.ModuleRegistry.unregister(name)
      end)

      assert :ok = Queue.validate_config(%{"queue_file" => "/tmp/q.json", "poll_ms" => 500})
      assert :ok = Queue.validate_config(%{})
    end

    test "refuses the block without registrar, presence or dialog_state" do
      saved =
        for m <- ["registrar", "presence", "dialog_state"], into: %{} do
          {m, Kelix.ModuleRegistry.lookup(m)}
        end

      on_exit(fn ->
        for {m, entry} <- saved,
            entry != nil,
            do: Kelix.ModuleRegistry.register(m, entry.module, entry.config)
      end)

      for m <- ["registrar", "presence", "dialog_state"],
          do: Kelix.ModuleRegistry.unregister(m)

      assert {:error, {:missing_module, "registrar"}} = Queue.validate_config(%{})
    end
  end

  describe "persistence" do
    test "a restart brings the queues and their members back", %{path: _path} do
      {:ok, _} = support(%{"ring_timeout" => "20"})

      {:ok, _} =
        control("member add", %{
          "domain" => @acd_domain,
          "slug" => "support",
          "aor" => "alice@example.com"
        })

      restart()

      assert [
               %Definition{
                 slug: "support",
                 ring_timeout: 20,
                 members: [%{aor: "alice@example.com", autopaused: false}]
               }
             ] = Queue.queues(@acd_domain)

      # and the queue's own process is back, under {domain, slug}
      assert %Definition{slug: "support"} =
               Kelix.Mod.Queue.Server.definition({@acd_domain, "support"})
    end

    test "restore merges equivalent AOR spellings and refuses contradictory duplicates", %{path: path} do
      File.write!(
        path,
        Jason.encode!(%{
          "version" => 1,
          "queues" => [
            %{
              "domain" => @acd_domain,
              "slug" => "dedup",
              "members" => [
                %{"aor" => "alice@alias.example", "autologin" => true},
                %{"aor" => "alice@example.com", "autologin" => true},
                %{"aor" => "sip:alice@alias.example", "autologin" => true},
                %{"aor" => "SIP:alice@alias.example", "autologin" => true},
                %{"aor" => "Sip:alice@example.com", "autologin" => true}
              ]
            },
            %{
              "domain" => @acd_domain,
              "slug" => "conflict",
              "members" => [
                %{"aor" => "SIP:alice@alias.example", "autologin" => true},
                %{"aor" => "alice@example.com", "autologin" => false}
              ]
            }
          ]
        })
      )

      restart()

      assert [
               %Definition{
                 slug: "dedup",
                 members: [%Member{aor: "alice@example.com", autologin: true}]
               }
             ] = Queue.queues()

      assert %Definition{members: [%Member{aor: "alice@example.com"}]} =
               Kelix.Mod.Queue.Server.definition({@acd_domain, "dedup"})

      assert Enum.count(Agents.members(), &(&1.aor == "alice@example.com")) == 1
    end

    @tag content: "{ not json"
    test "an unreadable file is left alone, and nothing is written over it", %{path: path} do
      {:ok, _} = support()
      assert File.read!(path) == "{ not json"
    end

    @tag content: ~s({"version": 1, "queues": [
             {"domain": "acd.example.com", "slug": "support", "strategy": "round_robin", "members": [{"aor": "alice@example.com"}]},
             {"domain": "acd.example.com", "slug": "bad", "strategy": "sideways"}]})
    test "one bad row does not cost the others" do
      assert [
               %Definition{
                 slug: "support",
                 strategy: "round_robin",
                 members: [%{aor: "alice@example.com"}]
               }
             ] = Queue.queues()
    end

    test "store round trip, field by field", %{path: path} do
      {:ok, _} =
        support(%{
          "strategy" => "round_robin",
          "ring_timeout" => "20",
          "wrapup" => "10",
          "max_wait" => "300",
          "join_empty" => "true",
          "retry" => "3",
          "autopause" => "true",
          "announce" => "30"
        })

      {:ok, _} =
        control("member add", %{
          "domain" => @acd_domain,
          "slug" => "support",
          "aor" => "alice@example.com",
          "autologin" => "true",
          "webrtc" => "false"
        })

      assert {:ok, [q]} = Store.load(path)
      assert q.strategy == "round_robin"
      assert q.ring_timeout == 20
      assert q.wrapup == 10
      assert q.max_wait == 300
      assert q.join_empty == true
      assert q.retry == 3
      assert q.autopause == true
      assert q.announce == 30

      assert [
               %Member{
                 aor: "alice@example.com",
                 autopaused: false,
                 autologin: true,
                 webrtc: false
               }
             ] = q.members
    end

    @tag content: ~s({"version": 1, "queues": [
             {"domain": "acd.example.com", "slug": "support", "members": [{"aor": "alice@example.com", "autologin": true}]}]})
    test "a file written before the webrtc flag reads it as true" do
      assert [
               %Definition{
                 slug: "support",
                 members: [%Member{aor: "alice@example.com", autologin: true, webrtc: true}]
               }
             ] = Queue.queues()
    end
  end

  # The rows an operator reads: the list counts the members, the detail lays
  # the definition out with the members as a table.
  describe "kelictl rendering" do
    setup do
      Kelix.Test.Fixtures.with_module("queue", Queue)
      :ok = Kelix.Control.Registry.register("queue", Queue.describe_control())
      on_exit(fn -> Kelix.Control.Registry.deregister("queue") end)
    end

    test "list renders a table; show lays the definition and the members out" do
      {:ok, _} = support()

      {:ok, _} =
        control("member add", %{
          "domain" => @acd_domain,
          "slug" => "support",
          "aor" => "alice@example.com"
        })

      {0, out} = Kelix.Control.CLI.run(["queue", "list"], node())
      [header, row] = String.split(out, "\n")
      assert header =~ ~r/^domain\s+slug\s+strategy\s+members$/
      assert row =~ ~r/acd\.example\.com\s+support\s+longest_idle\s+1$/

      {0, out} =
        Kelix.Control.CLI.run(
          ["queue", "show", "domain=#{@acd_domain}", "slug=support"],
          node()
        )

      assert out =~ ~r/^Strategy:\s+longest_idle$/m
      assert out =~ ~r/^Ring timeout:\s+15$/m
      assert out =~ "alice@example.com"
    end

    # `queue show support@acd.example.com` is the slug@domain form of
    # `domain=acd.example.com slug=support` — one token binds the two.
    test "show accepts a bare slug@domain token" do
      {:ok, _} = support()

      {0, out} =
        Kelix.Control.CLI.run(["queue", "show", "support@#{@acd_domain}"], node())

      assert out =~ "acd.example.com"
      assert out =~ "support"
      assert out =~ ~r/^Strategy:\s+longest_idle$/m
    end

    # Same for create and delete, whose only key arguments are domain + slug.
    test "create and delete accept a bare slug@domain token" do
      {0, _} = Kelix.Control.CLI.run(["queue", "create", "qtest@#{@acd_domain}"], node())

      {0, out} = Kelix.Control.CLI.run(["queue", "show", "qtest@#{@acd_domain}"], node())
      assert out =~ "qtest"

      {0, out} = Kelix.Control.CLI.run(["queue", "delete", "qtest@#{@acd_domain}"], node())
      assert out =~ "deleted"
      assert {3, _} = Kelix.Control.CLI.run(["queue", "show", "qtest@#{@acd_domain}"], node())
    end

    # `queue member add support@acd.example.com alice@example.com`: the first @
    # token is the queue (slug@domain), the second the agent.
    test "member add / member rm accept slug@domain then the aor" do
      {:ok, _} = support()

      {0, out} =
        Kelix.Control.CLI.run(
          ["queue", "member", "add", "support@#{@acd_domain}", "alice@example.com"],
          node()
        )

      assert out =~ "alice@example.com"

      {0, out} =
        Kelix.Control.CLI.run(
          ["queue", "member", "rm", "support@#{@acd_domain}", "alice@example.com"],
          node()
        )

      refute out =~ "alice@example.com"
    end

    # The shell completion offers the queues as `slug@domain` tokens — the bare
    # form that binds both — for every command taking a queue, and the members of
    # the queue the line already named for the member commands.
    test "completion lists the queues as slug@domain, and the members after the queue" do
      {:ok, _} = support()

      {:ok, _} =
        control("member add", %{
          "domain" => @acd_domain,
          "slug" => "support",
          "aor" => "alice@example.com"
        })

      {0, out} = Kelix.Control.CLI.run(["complete", "queue", "show", ""], node())
      assert String.split(out, "\n") == ["domain=", "slug=", "support@#{@acd_domain}"]

      {0, out} = Kelix.Control.CLI.run(["complete", "queue", "show", "sup"], node())
      assert String.split(out, "\n") == ["support@#{@acd_domain}"]

      # the member commands complete the queue the same way
      {0, out} = Kelix.Control.CLI.run(["complete", "queue", "member", "rm", ""], node())

      assert String.split(out, "\n") ==
               ["aor=", "domain=", "slug=", "support@#{@acd_domain}"]

      # once the queue is typed, the aor position offers its members
      {0, out} =
        Kelix.Control.CLI.run(
          ["complete", "queue", "member", "rm", "support@#{@acd_domain}", ""],
          node()
        )

      assert String.split(out, "\n") == ["alice@example.com", "aor="]

      {0, out} =
        Kelix.Control.CLI.run(
          ["complete", "queue", "member", "rm", "support@#{@acd_domain}", "ali"],
          node()
        )

      assert String.split(out, "\n") == ["alice@example.com"]
    end

    # The CLI form of a multi-word command: the words after the module name are
    # split into command name + arguments against the declared names, so
    # `queue member add …` runs the command declared as "member add".
    test "member add / member rm typed as several words run the multi-word commands" do
      {0, _} = Kelix.Control.CLI.run(["queue", "create", "domain=#{@acd_domain}", "slug=support"], node())

      {0, out} =
        Kelix.Control.CLI.run(
          ["queue", "member", "add", @acd_domain, "support", "alice@example.com"],
          node()
        )

      assert out =~ "alice@example.com"

      {0, out} =
        Kelix.Control.CLI.run(
          ["queue", "member", "rm", "domain=#{@acd_domain}", "slug=support", "aor=alice@example.com"],
          node()
        )

      refute out =~ "alice@example.com"
    end
  end

  # The same declarations as the REST frontal sees them.
  describe "REST" do
    import Plug.Test
    import Plug.Conn

    @opts Kelix.ControlAPI.init([])

    setup do
      prev = Application.get_env(:kelixip, :control_api)
      Application.put_env(:kelixip, :control_api, %{auth: "none"})
      Kelix.Test.Fixtures.with_module("queue", Queue)
      :ok = Kelix.Control.Registry.register("queue", Queue.describe_control())

      on_exit(fn ->
        Kelix.Control.Registry.deregister("queue")

        if prev,
          do: Application.put_env(:kelixip, :control_api, prev),
          else: Application.delete_env(:kelixip, :control_api)
      end)

      :ok
    end

    defp call(conn), do: Kelix.ControlAPI.call(conn, @opts)
    defp result(conn), do: Jason.decode!(conn.resp_body)["result"]

    defp post_json(path, params) do
      conn(:post, path, Jason.encode!(params))
      |> put_req_header("content-type", "application/json")
      |> call()
    end

    test "the queue resource tree: create 201 + Location, conflicts, list, show, members, delete" do
      conn =
        post_json("/modules/queue/queues", %{
          domain: @acd_domain,
          slug: "support",
          ring_timeout: 20
        })

      assert conn.status == 201
      assert get_resp_header(conn, "location") == ["/modules/queue/queues/#{@acd_domain}/support"]
      assert result(conn)["slug"] == "support"
      assert result(conn)["ring_timeout"] == 20

      # same declaration again: 409; a domain the node does not serve: 400
      assert post_json("/modules/queue/queues", %{domain: @acd_domain, slug: "support"}).status ==
               409

      assert post_json("/modules/queue/queues", %{domain: "nope.com", slug: "x"}).status == 400

      list = call(conn(:get, "/modules/queue/queues"))
      assert list.status == 200
      assert [%{"slug" => "support", "members" => 0}] = result(list)

      show = call(conn(:get, "/modules/queue/queues/#{@acd_domain}/support"))
      assert show.status == 200
      assert result(show)["strategy"] == "longest_idle"

      member =
        post_json("/modules/queue/queues/#{@acd_domain}/support/members", %{
          aor: "alice@example.com"
        })

      assert member.status == 200
      assert [%{"aor" => "alice@example.com"}] = result(member)["members"]

      # the autologin flag rides the API too
      bob =
        post_json("/modules/queue/queues/#{@acd_domain}/support/members", %{
          aor: "bob@example.com",
          autologin: true
        })

      assert bob.status == 200

      show2 = call(conn(:get, "/modules/queue/queues/#{@acd_domain}/support"))

      assert %{"aor" => "bob@example.com", "autologin" => true} =
               Enum.find(result(show2)["members"], &(&1["aor"] == "bob@example.com"))

      assert post_json("/modules/queue/queues/#{@acd_domain}/support/members", %{
               aor: "alice@example.com"
             }).status ==
               409

      gone =
        call(
          conn(:delete, "/modules/queue/queues/#{@acd_domain}/support/members/alice@example.com")
        )

      assert gone.status == 200

      assert call(conn(:get, "/modules/queue/queues/#{@acd_domain}/ghost")).status == 404

      assert call(conn(:delete, "/modules/queue/queues/#{@acd_domain}/support")).status == 200
      assert call(conn(:get, "/modules/queue/queues/#{@acd_domain}/support")).status == 404
    end
  end
end
