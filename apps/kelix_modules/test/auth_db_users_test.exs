defmodule Kelix.Mod.AuthDb.UsersTest do
  @moduledoc """
  The registered-accounts surface of the `auth_db` module — kelescope's `/users`
  panel: `subscribe_subscribers/2` + the `{:kelix_subscribers, …}` push, and the
  `user list|show|create|update|delete` control commands over both frontals.

  No database: the `subscriber` table is faked behind `Users.run/2`'s
  `:authdb_users_query` injection (the same trick `lookup_ha1/2` uses with
  `:ha1_lookup`) — an ETS table the fake interprets the module's SQL over. The
  fake stores the HA1 (to check what the module hashed) but its SELECTs never
  return it, exactly like the real queries.
  """
  use ExUnit.Case, async: false

  import ExUnit.CaptureLog
  import SIP.Test.Wait

  alias Kelix.Mod.AuthDb
  alias Kelix.Mod.AuthDb.Pool
  alias Kelix.Mod.AuthDb.Users

  @domain "users.example.com"
  @alias "alias.#{@domain}"
  @other "other.example.net"

  @domains """
  [[domain]]
  name = "#{@domain}"
  aliases = ["#{@alias}"]

  [[domain]]
  name = "#{@other}"
  """

  @config %{"database" => "kamailio", "username" => "kamailio", "password" => "x"}

  # ── the fake subscriber table ────────────────────────────────────────────────
  #
  # Interprets the SQL `Kelix.Mod.AuthDb.Users` emits (default table/columns,
  # `?` placeholders) over an ETS table of `{key, username, domain, ha1}`.

  defmodule FakeSubscribers do
    @table :auth_db_fake_subscribers

    def start! do
      if :ets.whereis(@table) == :undefined do
        :ets.new(@table, [:named_table, :public, :set])
      end

      :ets.delete_all_objects(@table)
      :ets.insert(@table, {:up, true})
      :ok
    end

    def set_up(up?), do: :ets.insert(@table, {:up, up?})

    defp up?, do: :ets.lookup(@table, :up) == [{:up, true}]

    def ha1_of(username, domain) do
      case :ets.lookup(@table, {username, domain}) do
        [{_, _, _, ha1}] -> ha1
        [] -> nil
      end
    end

    def has?(username, domain), do: :ets.member(@table, {username, domain})

    def query(sql, params) do
      if up?(), do: handle(sql, params), else: {:error, :econnrefused}
    end

    defp handle("SELECT 1", _params), do: {:ok, %{rows: [[1]]}}

    defp handle("INSERT INTO " <> _, [username, domain, ha1]) do
      :ets.insert(@table, {{username, domain}, username, domain, ha1})
      {:ok, %{num_rows: 1, rows: []}}
    end

    defp handle("UPDATE " <> rest, params) do
      [_table, sets_where] = String.split(rest, " SET ", parts: 2)
      [sets, _where] = String.split(sets_where, " WHERE ", parts: 2)
      cols = for c <- String.split(sets, ", "), do: c |> String.split(" = ") |> hd()
      {values, [old_user, old_domain]} = Enum.split(params, length(cols))

      case :ets.lookup(@table, {old_user, old_domain}) do
        [{_, u, d, ha1}] ->
          new = Map.new(Enum.zip(cols, values))
          row = {Map.get(new, "username", u), Map.get(new, "domain", d), Map.get(new, "ha1", ha1)}
          :ets.delete(@table, {old_user, old_domain})
          :ets.insert(@table, {{elem(row, 0), elem(row, 1)}, elem(row, 0), elem(row, 1), elem(row, 2)})
          {:ok, %{num_rows: 1, rows: []}}

        [] ->
          {:ok, %{num_rows: 0, rows: []}}
      end
    end

    defp handle("DELETE FROM " <> _, [username, domain]) do
      :ets.delete(@table, {username, domain})
      {:ok, %{num_rows: 1, rows: []}}
    end

    defp handle("SELECT " <> _ = sql, params) do
      rows =
        cond do
          String.contains?(sql, "LIMIT 1") ->
            [username, domain] = params

            case :ets.lookup(@table, {username, domain}) do
              [{_, u, d, ha1}] -> [[u, d, flag(ha1)]]
              [] -> []
            end

          String.contains?(sql, " WHERE ") ->
            [domain] = params
            for {_, u, d, ha1} <- :ets.tab2list(@table), d == domain, do: [u, d, flag(ha1)]

          true ->
            for {_, u, d, ha1} <- :ets.tab2list(@table), do: [u, d, flag(ha1)]
        end

      {:ok, %{rows: Enum.sort(rows)}}
    end

    # MyXQL answers a boolean expression with 1/0 — what the module maps to ha1_set
    defp flag(ha1), do: if(is_binary(ha1) and ha1 != "", do: 1, else: 0)
  end

  alias FakeSubscribers

  # ── arrange ──────────────────────────────────────────────────────────────────

  setup do
    Kelix.Test.Fixtures.serve_domains(@domains)

    prev_cfg = Application.get_env(:kelixip, AuthDb)
    AuthDb.configure(@config)

    on_exit(fn ->
      if prev_cfg, do: Application.put_env(:kelixip, AuthDb, prev_cfg), else: Application.delete_env(:kelixip, AuthDb)
    end)

    FakeSubscribers.start!()
    Application.put_env(:kelixip, :authdb_users_query, &FakeSubscribers.query/2)
    on_exit(fn -> Application.delete_env(:kelixip, :authdb_users_query) end)

    # a registered (dummy) link, so the service sees the base as connected —
    # `Process.whereis(Pool.conn())` is what distinguishes "no link" from "down"
    conn = Pool.conn()

    unless Process.whereis(conn) do
      sleeper = spawn(fn -> :timer.sleep(:infinity) end)
      Process.register(sleeper, conn)

      on_exit(fn ->
        if Process.whereis(conn) == sleeper do
          Process.unregister(conn)
          Process.exit(sleeper, :kill)
        end
      end)
    end

    # the module's service alone (not the pool — the fake query replaces it)
    start_supervised!({AuthDb, %{}})

    :ok
  end

  # run `fun` with no registered link, then put the link back
  defp without_link(fun) do
    conn = Pool.conn()
    pid = Process.whereis(conn)
    if pid, do: Process.unregister(conn)

    try do
      fun.()
    after
      if pid, do: Process.register(pid, conn)
    end
  end

  defp create(aor, password, extra \\ %{}) do
    AuthDb.handle_control("user create", Map.merge(%{"aor" => aor, "password" => password}, extra))
  end

  # ── the live view ────────────────────────────────────────────────────────────

  describe "subscribe_subscribers/2" do
    test "the snapshot holds the domain's rows, without any HA1" do
      {:ok, _} = create("alice@#{@domain}", "secret")
      {:ok, _} = create("bob@#{@domain}", "other")
      {:ok, _} = create("carol@#{@other}", "pw")

      assert {:ok, %{domain: @domain, owner: owner, subscribers: rows}} =
               AuthDb.subscribe_subscribers(self(), @domain)

      assert is_pid(owner)
      assert rows == [
               %{username: "alice", domain: @domain, ha1_set: true},
               %{username: "bob", domain: @domain, ha1_set: true}
             ]

      refute Enum.any?(rows, &Map.has_key?(&1, :ha1))
    end

    test "an alias, any case, resolves to the canonical name" do
      assert {:ok, %{domain: @domain, subscribers: []}} =
               AuthDb.subscribe_subscribers(self(), String.upcase(@alias))
    end

    test "owner: nil and no rows when there is no link to the base at all" do
      without_link(fn ->
        assert {:ok, %{domain: @domain, owner: nil, subscribers: []}} =
                 AuthDb.subscribe_subscribers(self(), @domain)
      end)
    end

    test "{:error, :down} when the base does not answer the SELECT" do
      FakeSubscribers.set_up(false)
      assert {:error, :down} = AuthDb.subscribe_subscribers(self(), @domain)
    end

    test "pushes upsert/remove at each change, to the domain's subscribers only" do
      {:ok, _} = AuthDb.subscribe_subscribers(self(), @domain)

      {:ok, _} = create("alice@#{@domain}", "secret")

      assert_receive {:kelix_subscribers, @domain,
                      {:upsert, %{username: "alice", domain: @domain, ha1_set: true}}}

      {:ok, _} =
        AuthDb.handle_control("user update", %{
          "aor" => "alice@#{@domain}",
          "new_aor" => "alicia@#{@domain}"
        })

      assert_receive {:kelix_subscribers, @domain, {:remove, "alice@#{@domain}"}}

      assert_receive {:kelix_subscribers, @domain,
                      {:upsert, %{username: "alicia", domain: @domain, ha1_set: true}}}

      {:ok, _} = AuthDb.handle_control("user delete", %{"aor" => "alicia@#{@domain}"})
      assert_receive {:kelix_subscribers, @domain, {:remove, "alicia@#{@domain}"}}

      # an account of another domain is not pushed to this subscription
      {:ok, _} = create("carol@#{@other}", "pw")
      refute_receive {:kelix_subscribers, @domain, _}
    end

    test "unsubscribe stops the pushes" do
      {:ok, _} = AuthDb.subscribe_subscribers(self(), @domain)
      assert :ok = AuthDb.unsubscribe_subscribers(self(), @domain)

      {:ok, _} = create("alice@#{@domain}", "secret")
      refute_receive {:kelix_subscribers, @domain, _}
    end

    test "a dead subscriber is dropped on its :DOWN" do
      other = spawn(fn -> :timer.sleep(:infinity) end)
      assert {:ok, _} = AuthDb.subscribe_subscribers(other, @domain)
      assert %{subs: subs} = :sys.get_state(AuthDb)
      assert Map.has_key?(subs, other)

      Process.exit(other, :kill)
      assert until!(fn -> not Map.has_key?(:sys.get_state(AuthDb).subs, other) end)
    end
  end

  # ── the commands ───────────────────────────────────────────────────────────────

  describe "user list" do
    test "every account, or one domain's — by name or alias; :unknown_domain otherwise" do
      {:ok, _} = create("alice@#{@domain}", "secret")
      {:ok, _} = create("carol@#{@other}", "pw")

      assert {:ok, rows} = AuthDb.handle_control("user list", %{})

      assert Enum.sort_by(rows, & &1.username) == [
               %{username: "alice", domain: @domain, ha1_set: true},
               %{username: "carol", domain: @other, ha1_set: true}
             ]

      assert {:ok, [%{username: "alice"}]} =
               AuthDb.handle_control("user list", %{"domain" => @domain})

      assert {:ok, [%{username: "alice"}]} =
               AuthDb.handle_control("user list", %{"domain" => String.upcase(@alias)})

      assert {:error, :unknown_domain} =
               AuthDb.handle_control("user list", %{"domain" => "ghost.example.org"})
    end

    test ":down when the base does not answer" do
      FakeSubscribers.set_up(false)
      assert {:error, :down} = AuthDb.handle_control("user list", %{})
    end
  end

  describe "user show" do
    test "the row, without the HA1" do
      {:ok, _} = create("alice@#{@domain}", "secret")

      assert {:ok, %{username: "alice", domain: @domain, ha1_set: true}} =
               AuthDb.handle_control("user show", %{"aor" => "alice@#{@domain}"})
    end

    test ":not_found for an unknown account, an unserved domain, a malformed aor" do
      {:ok, _} = create("alice@#{@domain}", "secret")

      assert {:error, :not_found} =
               AuthDb.handle_control("user show", %{"aor" => "ghost@#{@domain}"})

      assert {:error, :not_found} =
               AuthDb.handle_control("user show", %{"aor" => "alice@ghost.example.org"})

      assert {:error, :not_found} = AuthDb.handle_control("user show", %{"aor" => "no-at-sign"})
    end
  end

  describe "user create" do
    test "hashes the cleartext password into HA1 (md5 by default) and stores only that" do
      assert {:ok, %{aor: "alice@#{@domain}"}} = create("alice@#{@domain}", "secret")

      assert FakeSubscribers.ha1_of("alice", @domain) ==
               SIP.Auth.compute_ha1("MD5", "alice", @domain, "secret")
    end

    test "password_hash = sha256 salts the HA1 with SHA-256" do
      AuthDb.configure(Map.put(@config, "password_hash", "sha256"))
      on_exit(fn -> AuthDb.configure(@config) end)

      {:ok, _} = create("alice@#{@domain}", "secret")

      assert FakeSubscribers.ha1_of("alice", @domain) ==
               SIP.Auth.compute_ha1("SHA-256", "alice", @domain, "secret")
    end

    test "the realm is the canonical name: an alias in the aor folds to it" do
      assert {:ok, %{aor: "alice@#{@domain}"}} = create("alice@#{@alias}", "secret")
      assert FakeSubscribers.has?("alice", @domain)
      assert FakeSubscribers.ha1_of("alice", @domain) == SIP.Auth.compute_ha1("MD5", "alice", @domain, "secret")
    end

    test "username + domain is the aor spelled out" do
      assert {:ok, %{aor: "bob@#{@domain}"}} =
               AuthDb.handle_control("user create", %{
                 "username" => "bob",
                 "domain" => @domain,
                 "password" => "pw"
               })

      assert FakeSubscribers.has?("bob", @domain)
    end

    test "the refusals: :exists, :unknown_domain, :invalid, :down" do
      {:ok, _} = create("alice@#{@domain}", "secret")

      assert {:error, :exists} = create("alice@#{@domain}", "another")
      assert {:error, :unknown_domain} = create("alice@ghost.example.org", "pw")
      assert {:error, :invalid} = create("alice@#{@domain}", "")
      assert {:error, :invalid} = AuthDb.handle_control("user create", %{"domain" => @domain})
      assert {:error, :invalid} = create("no-at-sign", "pw")

      FakeSubscribers.set_up(false)
      assert {:error, :down} = create("mallory@#{@domain}", "pw")
    end

    test "the audit line names the command, the aor and the admin — never the password" do
      log =
        capture_log(fn ->
          assert {:ok, _} = create("alice@#{@domain}", "s3cret-pw", %{"admin" => "kel@scope"})
        end)

      assert log =~ "user create"
      assert log =~ "alice@#{@domain}"
      assert log =~ "kel@scope"
      refute log =~ "s3cret-pw"
    end
  end

  describe "user update" do
    test "a new password re-hashes the HA1; a new aor moves the account" do
      {:ok, _} = create("alice@#{@domain}", "secret")

      assert {:ok, %{aor: "alice@#{@domain}"}} =
               AuthDb.handle_control("user update", %{
                 "aor" => "alice@#{@domain}",
                 "password" => "new-pw"
               })

      ha1_after_pw = FakeSubscribers.ha1_of("alice", @domain)

      assert ha1_after_pw == SIP.Auth.compute_ha1("MD5", "alice", @domain, "new-pw")

      assert {:ok, %{aor: "alicia@#{@domain}"}} =
               AuthDb.handle_control("user update", %{
                 "aor" => "alice@#{@domain}",
                 "new_aor" => "alicia@#{@domain}"
               })

      refute FakeSubscribers.has?("alice", @domain)
      # no new password: the stored HA1 is kept as it is (no cleartext to re-hash)
      assert FakeSubscribers.ha1_of("alicia", @domain) == ha1_after_pw
    end

    test "moving to another served domain re-salts the HA1 with the new realm" do
      {:ok, _} = create("alice@#{@domain}", "secret")

      assert {:ok, %{aor: "alice@#{@other}"}} =
               AuthDb.handle_control("user update", %{
                 "aor" => "alice@#{@domain}",
                 "new_aor" => "alice@#{@other}",
                 "password" => "pw"
               })

      assert FakeSubscribers.ha1_of("alice", @other) ==
               SIP.Auth.compute_ha1("MD5", "alice", @other, "pw")
    end

    test "the refusals: :invalid, :not_found, :exists, :unknown_domain, :down" do
      {:ok, _} = create("alice@#{@domain}", "secret")
      {:ok, _} = create("bob@#{@domain}", "pw")

      # nothing to change
      assert {:error, :invalid} =
               AuthDb.handle_control("user update", %{"aor" => "alice@#{@domain}"})

      assert {:error, :not_found} =
               AuthDb.handle_control("user update", %{"aor" => "ghost@#{@domain}", "password" => "x"})

      # new_aor on an existing account
      assert {:error, :exists} =
               AuthDb.handle_control("user update", %{
                 "aor" => "alice@#{@domain}",
                 "new_aor" => "bob@#{@domain}"
               })

      assert {:error, :unknown_domain} =
               AuthDb.handle_control("user update", %{
                 "aor" => "alice@#{@domain}",
                 "new_aor" => "alice@ghost.example.org"
               })

      assert {:error, :invalid} =
               AuthDb.handle_control("user update", %{
                 "aor" => "alice@#{@domain}",
                 "new_aor" => "no-at-sign"
               })

      FakeSubscribers.set_up(false)

      assert {:error, :down} =
               AuthDb.handle_control("user update", %{"aor" => "alice@#{@domain}", "password" => "x"})
    end
  end

  describe "user delete" do
    test "deletes the account; :not_found for an unknown one; :down when the base is down" do
      {:ok, _} = create("alice@#{@domain}", "secret")

      assert {:ok, %{aor: "alice@#{@domain}", deleted: true}} =
               AuthDb.handle_control("user delete", %{"aor" => "alice@#{@domain}"})

      refute FakeSubscribers.has?("alice", @domain)

      assert {:error, :not_found} =
               AuthDb.handle_control("user delete", %{"aor" => "alice@#{@domain}"})

      assert {:error, :not_found} =
               AuthDb.handle_control("user delete", %{"aor" => "alice@ghost.example.org"})

      FakeSubscribers.set_up(false)

      assert {:error, :down} =
               AuthDb.handle_control("user delete", %{"aor" => "bob@#{@domain}"})
    end
  end

  describe "no secret anywhere" do
    test "no reply of any command carries the HA1 or the password" do
      {:ok, _} = create("alice@#{@domain}", "s3cret-pw")
      ha1 = FakeSubscribers.ha1_of("alice", @domain)

      replies =
        Enum.flat_map(
          [
            {"user list", %{}},
            {"user list", %{"domain" => @domain}},
            {"user show", %{"aor" => "alice@#{@domain}"}},
            {"user create", %{"aor" => "bob@#{@domain}", "password" => "other-pw"}},
            {"user update", %{"aor" => "bob@#{@domain}", "password" => "third"}},
            {"user delete", %{"aor" => "bob@#{@domain}"}}
          ],
          fn {cmd, args} ->
            case AuthDb.handle_control(cmd, args) do
              {:ok, result} -> [result]
              other -> [other]
            end
          end
        )

      blob = inspect(replies)
      refute blob =~ ha1
      refute blob =~ "s3cret-pw"
      refute blob =~ "other-pw"
      refute blob =~ "third"

      for reply <- replies do
        refute inspect(reply) =~ "ha1\""
      end
    end
  end

  # ── the REST frontal, on the real declarations ───────────────────────────────

  describe "REST /modules/auth_db" do
    import Plug.Test
    import Plug.Conn

    @opts Kelix.ControlAPI.init([])

    setup do
      prev = Application.get_env(:kelixip, :control_api)
      Application.put_env(:kelixip, :control_api, %{auth: "none"})

      Kelix.Test.Fixtures.with_module("auth_db", AuthDb)
      assert :ok = Kelix.Control.Registry.register("auth_db", AuthDb.describe_control())

      on_exit(fn ->
        Kelix.Control.Registry.deregister("auth_db")

        if prev,
          do: Application.put_env(:kelixip, :control_api, prev),
          else: Application.delete_env(:kelixip, :control_api)
      end)

      :ok
    end

    defp call(conn), do: Kelix.ControlAPI.call(conn, @opts)
    defp body(conn), do: Jason.decode!(conn.resp_body)

    defp post_json(path, params) do
      conn(:post, path, Jason.encode!(params))
      |> put_req_header("content-type", "application/json")
      |> call()
    end

    defp put_json(path, params) do
      conn(:put, path, Jason.encode!(params))
      |> put_req_header("content-type", "application/json")
      |> call()
    end

    test "GET /modules/auth_db lists the declared commands (discovery)" do
      conn = call(conn(:get, "/modules/auth_db"))
      assert conn.status == 200

      names = Enum.map(body(conn)["commands"], & &1["name"])
      assert "show" in names
      assert "user list" in names
      assert "user create" in names

      create = Enum.find(body(conn)["commands"], &(&1["name"] == "user create"))
      assert create["methods"] == ["post"]
      assert create["path"] == "/users"
      assert create["errors"]["exists"] == 409
    end

    test "the CRUD round-trip: list, create 201, duplicate 409, show, update, delete, 404" do
      assert call(conn(:get, "/modules/auth_db/users")).status == 200

      conn = post_json("/modules/auth_db/users", %{"aor" => "alice@#{@domain}", "password" => "secret"})
      assert conn.status == 201
      assert body(conn)["result"]["aor"] == "alice@#{@domain}"

      # the stored HA1 is the md5 one — the password never went to the base
      assert FakeSubscribers.ha1_of("alice", @domain) ==
               SIP.Auth.compute_ha1("MD5", "alice", @domain, "secret")

      conn = post_json("/modules/auth_db/users", %{"aor" => "alice@#{@domain}", "password" => "x"})
      assert conn.status == 409

      conn = post_json("/modules/auth_db/users", %{"aor" => "alice@ghost.example.org", "password" => "x"})
      assert conn.status == 400

      conn = call(conn(:get, "/modules/auth_db/users/alice@#{@domain}"))
      assert conn.status == 200
      assert body(conn)["result"] == %{"username" => "alice", "domain" => @domain, "ha1_set" => true}

      conn = call(conn(:get, "/modules/auth_db/users?domain=#{@domain}"))
      assert conn.status == 200
      assert [%{"username" => "alice"}] = body(conn)["result"]

      conn = put_json("/modules/auth_db/users/alice@#{@domain}", %{"password" => "new-pw"})
      assert conn.status == 200
      assert FakeSubscribers.ha1_of("alice", @domain) ==
               SIP.Auth.compute_ha1("MD5", "alice", @domain, "new-pw")

      conn = call(conn(:delete, "/modules/auth_db/users/alice@#{@domain}"))
      assert conn.status == 200

      conn = call(conn(:get, "/modules/auth_db/users/alice@#{@domain}"))
      assert conn.status == 404
    end

    test "an empty password on create is a 400, a down base a 503" do
      conn = post_json("/modules/auth_db/users", %{"aor" => "alice@#{@domain}", "password" => ""})
      assert conn.status == 400

      FakeSubscribers.set_up(false)
      conn = post_json("/modules/auth_db/users", %{"aor" => "alice@#{@domain}", "password" => "secret"})
      assert conn.status == 503
    end
  end

  # ── kelictl, on the same declarations ───────────────────────────────────────

  describe "kelictl auth_db user …" do
    setup do
      Kelix.Test.Fixtures.with_module("auth_db", AuthDb)
      assert :ok = Kelix.Control.Registry.register("auth_db", AuthDb.describe_control())
      on_exit(fn -> Kelix.Control.Registry.deregister("auth_db") end)
      :ok
    end

    defp run(argv), do: Kelix.Control.CLI.run(argv, node())

    test "auth_db help lists the user commands, with the password caution" do
      {0, text} = run(["auth_db", "help"])
      assert text =~ "user list"
      assert text =~ "user create"
      assert text =~ "user update"
      assert text =~ "user delete"
      assert text =~ "shell history"
    end

    test "user create <aor> <password> positionally, then list, show, update, delete" do
      assert {0, out} = run(["auth_db", "user", "create", "alice@#{@domain}", "secret"])
      assert out =~ "alice@#{@domain}"
      # hashed before the write — the cleartext never reached the "base"
      assert FakeSubscribers.ha1_of("alice", @domain) ==
               SIP.Auth.compute_ha1("MD5", "alice", @domain, "secret")

      assert {0, out} = run(["auth_db", "user", "list", @domain])
      assert out =~ "alice"

      assert {0, out} = run(["auth_db", "user", "show", "alice@#{@domain}"])
      assert out =~ "alice"

      assert {0, _} =
               run(["auth_db", "user", "update", "alice@#{@domain}", "new_aor=alicia@#{@domain}"])

      assert {0, out} = run(["auth_db", "user", "list"])
      assert out =~ "alicia"
      refute out =~ "alice@"

      assert {0, _} = run(["auth_db", "user", "delete", "alicia@#{@domain}"])
      # not found anymore → the existing exit code 3
      assert {3, _} = run(["auth_db", "user", "show", "alicia@#{@domain}"])
    end

    test "the exit codes on refusal: duplicate → 4, unknown domain / bad args → 2, down → 5" do
      assert {0, _} = run(["auth_db", "user", "create", "alice@#{@domain}", "secret"])
      assert {4, _} = run(["auth_db", "user", "create", "alice@#{@domain}", "other"])
      assert {2, _} = run(["auth_db", "user", "create", "alice@ghost.example.org", "pw"])
      assert {2, _} = run(["auth_db", "user", "create", "alice@#{@domain}", ""])

      FakeSubscribers.set_up(false)
      assert {5, _} = run(["auth_db", "user", "create", "bob@#{@domain}", "pw"])
    end

    test "the bare tokens bind the declared arguments (what the CLI line above runs)" do
      {bound, _free} =
        Kelix.Control.positional_binding("auth_db", "user create", %{}, ["alice@#{@domain}", "secret"])

      assert bound["password"] == "secret"
      # the `user@domain` token splits over aor + domain, and aor_arg recombines them
      assert Users.aor_arg(bound) == "alice@#{@domain}"

      {bound, _} =
        Kelix.Control.positional_binding("auth_db", "user update", %{}, [
          "alice@#{@domain}",
          "bob@#{@domain}"
        ])

      assert bound["aor"] == "alice@#{@domain}"
      assert bound["new_aor"] == "bob@#{@domain}"

      {bound, _} = Kelix.Control.positional_binding("auth_db", "user list", %{}, [@domain])
      assert bound["domain"] == @domain
    end
  end
end
