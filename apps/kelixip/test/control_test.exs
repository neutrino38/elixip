defmodule Kelix.ControlTest do
  # Kelix.Control verbs (design §10.1). The :kelixip app is running, so the
  # surfaces (InstancePool, MediaPool, Domains, ScriptRegistry, ModuleRegistry)
  # are live singletons — empty at boot.
  use ExUnit.Case, async: false

  import ExUnit.CaptureLog

  alias Kelix.Control

  # a valid registrar script that stays alive until told to shut down
  @waiter Path.join(__DIR__, "support/scripts/waiter.exs")

  # a module exposing a control command, and one without a control surface
  defmodule FakeCtl do
    def handle_control("ping", _args), do: {:ok, :pong}
    def handle_control(_cmd, _args), do: {:error, :unknown_cmd}
  end

  defmodule BareMod do
  end

  describe "module-contributed commands" do
    test "module_command/3 routes to the module's handle_control/2" do
      Kelix.Test.Fixtures.with_module("fake", FakeCtl)

      assert Control.module_command("fake", "ping", %{}) == {:ok, :pong}
      assert Control.module_command("fake", "nope", %{}) == {:error, :unknown_cmd}
    end

    test "module_command/3 on a module without a control surface" do
      Kelix.Test.Fixtures.with_module("bare", BareMod)

      assert Control.module_command("bare", "x", %{}) == {:error, :no_command_surface}
    end

    test "module_reload/1 on an unconfigured module" do
      assert Control.module_reload("registrar") == {:error, :not_configured}
    end
  end

  describe "subscribe_subscribers/2 (the auth_db live view, kelescope's /users panel)" do
    # The auth_db module is loadable, absent from the core: a fake exporting the
    # two facades is the whole contract here.
    defmodule FakeAuthDb do
      def subscribe_subscribers(_pid, domain) do
        if Application.get_env(:kelixip, :fake_auth_db_down) do
          {:error, :down}
        else
          {:ok, %{domain: domain, owner: self(), subscribers: [%{username: "alice", domain: domain, ha1_set: true}]}}
        end
      end

      def unsubscribe_subscribers(_pid, _domain), do: :ok
    end

    @subs_domains """
    [[domain]]
    name = "subs.example.com"
    aliases = ["subs.example.fr"]
    """

    setup do
      Kelix.Test.Fixtures.serve_domains(@subs_domains)
      :ok
    end

    test "the domain is resolved the way inbound traffic is: alias, any case → canonical" do
      Kelix.Test.Fixtures.with_module("auth_db", FakeAuthDb)

      for host <- ["subs.example.com", "SUBS.EXAMPLE.COM", "subs.example.fr", "Subs.Example.FR"] do
        assert {:ok, %{domain: "subs.example.com", owner: owner, subscribers: [row]}} =
                 Control.subscribe_subscribers(self(), host)

        assert is_pid(owner)
        assert row == %{username: "alice", domain: "subs.example.com", ha1_set: true}
      end
    end

    test "an unserved domain is :not_found" do
      Kelix.Test.Fixtures.with_module("auth_db", FakeAuthDb)
      assert Control.subscribe_subscribers(self(), "ghost.example.org") == {:error, :not_found}
    end

    test "a base that does not answer is passed through as {:error, :down}" do
      Kelix.Test.Fixtures.with_module("auth_db", FakeAuthDb)
      Application.put_env(:kelixip, :fake_auth_db_down, true)
      on_exit(fn -> Application.delete_env(:kelixip, :fake_auth_db_down) end)

      assert Control.subscribe_subscribers(self(), "subs.example.com") == {:error, :down}
    end

    test "a node without the auth_db module answers owner: nil, no rows" do
      assert {:ok, %{domain: "subs.example.com", owner: nil, subscribers: []}} =
               Control.subscribe_subscribers(self(), "subs.example.com")
    end

    test "unsubscribe_subscribers/2 is :ok, also for an unserved domain" do
      Kelix.Test.Fixtures.with_module("auth_db", FakeAuthDb)
      assert Control.unsubscribe_subscribers(self(), "subs.example.fr") == :ok
      assert Control.unsubscribe_subscribers(self(), "ghost.example.org") == :ok
    end
  end

  describe "module status (generic, the core names no module)" do
    defmodule Reporting do
      def status(), do: %{conferences: 2, participants: 5}
    end

    defmodule Quiet do
      def describe(), do: %{version: "1.0", exports: []}
    end

    setup do
      Kelix.Test.Fixtures.with_module("reporting", Reporting)
      Kelix.Test.Fixtures.with_module("quiet", Quiet)

      :ok
    end

    test "status/0 carries what each module reports, and nothing for the silent ones" do
      status = Control.status().module_status

      assert status["reporting"] == %{conferences: 2, participants: 5}
      refute Map.has_key?(status, "quiet")
    end

    test "kelictl renders one line per reporting module" do
      {0, text} = Kelix.Control.CLI.run(["status"], node())

      assert text =~ "reporting:"
      assert text =~ "conferences 2"
      refute text =~ "quiet:"
    end
  end

  describe "domains/0 + domain/1" do
    @domains_toml """
    [[domain]]
    name = "ctl.example.com"
    aliases = ["ctl.example.fr"]
    max_calls = 500

    [domain.registrar]
    script = "registrar-example.exs"
    default_expires = 3600

    [[domain.call]]
    pattern = "0[1-9]XXXXXXXX"
    script = "user2pstn.exs"

    [[domain.call]]
    default = true
    script = "catchall.exs"

    [[domain]]
    name = "bare.example.net"
    """

    setup do
      # the singleton is shared with the rest of the suite: the fixture leaves it
      # empty again on exit
      Kelix.Test.Fixtures.serve_domains(@domains_toml)
      :ok
    end

    test "domains/0 lists every served domain, in domains.toml order" do
      assert [first, second] = Control.domains()
      assert first.name == "ctl.example.com"
      assert second.name == "bare.example.net"
    end

    test "domains/0 carries the properties and the live counters" do
      [d, bare] = Control.domains()

      assert d.aliases == ["ctl.example.fr"]
      assert d.max_calls == 500
      assert d.functions == [:registrar, :calls]
      assert d.registrar == %{script: "registrar-example.exs", default_expires: 3600}
      # No [[domain.presence]] block: the function is served on no event package.
      assert d.presence == []
      assert d.active_calls == 0
      assert d.registrations == 0

      # a domain with no function block serves nothing — and says so
      assert bare.functions == []
      assert bare.max_calls == nil
      assert bare.dial_plan == []
    end

    test "the dial-plan keeps its order, the catch-all marked as such" do
      [d, _bare] = Control.domains()

      assert d.dial_plan == [
               %{pattern: "0[1-9]XXXXXXXX", default: false, script: "user2pstn.exs"},
               %{pattern: nil, default: true, script: "catchall.exs"}
             ]
    end

    test "domain/1 resolves a name or an alias, case-insensitively" do
      assert {:ok, d} = Control.domain("ctl.example.com")
      assert d.name == "ctl.example.com"

      # an operator sees the alias on the wire, so `show` must answer for it
      assert {:ok, ^d} = Control.domain("CTL.EXAMPLE.FR")
      assert Control.domain("unknown.example.org") == {:error, :not_found}
    end

    test "domain/1 counts the calls in progress on that domain only" do
      spawn_watched("ctl.example.com")

      assert {:ok, d} = Control.domain("ctl.example.com")
      assert d.active_calls == 1
      assert {:ok, %{active_calls: 0}} = Control.domain("bare.example.net")
    end
  end

  describe "chat rules" do
    @chat_toml """
    [[domain]]
    name = "chat.example.com"

    [[domain.chat]]
    pattern = "mybot"
    script = "mybot.exs"
    idle_timeout = 3600

    [[domain.chat]]
    default = true
    script = "p2p-chat.exs"

    [[domain.call]]
    default = true
    script = "catchall.exs"
    """

    setup do
      Kelix.Test.Fixtures.serve_domains(@chat_toml)
      :ok
    end

    test "a chat rule carries its idle timeout, the default included; a call rule none" do
      assert {:ok, d} = Control.domain("chat.example.com")
      assert :chat in d.functions

      assert d.chat == [
               %{pattern: "mybot", default: false, script: "mybot.exs", idle_timeout: 3600},
               %{pattern: nil, default: true, script: "p2p-chat.exs", idle_timeout: 300}
             ]

      assert d.dial_plan == [%{pattern: nil, default: true, script: "catchall.exs"}]
    end

    test "kelictl prints the idle timeout on the chat rules only" do
      {0, text} = Kelix.Control.CLI.run(["domain", "show", "chat.example.com"], node())

      assert text =~ ~r/mybot\s+-> mybot\.exs .* idle 3600s/
      assert text =~ ~r/\(default\) -> p2p-chat\.exs .* idle 300s/
      assert text =~ ~r/\(default\) -> catchall\.exs +\[[^\]]*\]$/m
    end
  end

  describe "registrations/1 + registration/1" do
    @reg_domains """
    [[domain]]
    name = "reg.example.com"
    aliases = ["reg.example.fr"]

    [[domain]]
    name = "other.example.net"

    [[domain]]
    name = "thin.example.net"
    """

    # The registrar is a loadable module, absent from the core: Control reaches it
    # through the module registry, so a fake exporting `all/1` is all it takes. The
    # bindings are plain maps — Control matches them structurally for that reason.
    defmodule FakeRegistrar do
      @uri %SIP.Uri{scheme: "sip:", userpart: "alice", domain: "10.0.0.9", port: 5060}

      # fixed by the setup, so two reads of the same binding are the same binding
      def all("reg.example.com") do
        %{
          "alice" => [
            %{
              contact: @uri,
              expires_at: Application.get_env(:kelixip, :fake_reg_expires_at),
              # behind a NAT this is *not* what the contact URI says
              received: {"udp", {10, 0, 0, 9}, 45_112},
              flow_module: SIP.Transport.UDP,
              instance: "<urn:uuid:f81d4fae>",
              reg_id: "1",
              methods: nil,
              user_agent: "Linphone/6.2.0 (Windows)",
              callid: "1dae1ac7-0503-1240-45af-60189533c4e1",
              cseq: 118_060_286
            }
          ]
        }
      end

      # a binding the registrar stored with nothing but a contact
      def all("thin.example.net"),
        do: %{"alice" => [%{contact: @uri, expires_at: nil}]}

      def all(_domain), do: %{}
    end

    setup do
      Kelix.Test.Fixtures.serve_domains(@reg_domains)
      Kelix.Test.Fixtures.with_module("registrar", FakeRegistrar)
      Application.put_env(:kelixip, :fake_reg_expires_at, DateTime.add(DateTime.utc_now(), 340))
      on_exit(fn -> Application.delete_env(:kelixip, :fake_reg_expires_at) end)

      :ok
    end

    test "registrations/1 renders each binding with what the registrar stored" do
      assert {:ok, %{domain: "reg.example.com", registrations: [%{aor: "alice", contacts: [c]}]}} =
               Control.registrations("reg.example.com")

      # the default port is not spelled out — this is the stack's own serialization
      assert c.uri == "sip:alice@10.0.0.9"
      # the operator question is the remaining time, not an absolute instant
      assert c.expires_in in 339..340
      assert c.source == "udp 10.0.0.9:45112"
      assert c.transport == "udp"
      assert c.instance == "<urn:uuid:f81d4fae>"
      assert c.reg_id == "1"
      assert c.methods == nil
      assert c.user_agent == "Linphone/6.2.0 (Windows)"
      assert c.callid == "1dae1ac7-0503-1240-45af-60189533c4e1"
      assert c.cseq == 118_060_286
    end

    test "registrations/0 lists every served domain, empty ones included" do
      assert [first, second, _thin] = Control.registrations()
      assert first.domain == "reg.example.com"
      assert [%{aor: "alice"}] = first.registrations

      # served, nobody registered: an entry, not an absence
      assert second == %{domain: "other.example.net", registrations: []}
    end

    test "registration/2 returns the row the list holds for that AOR" do
      assert {:ok, row} = Control.registration("reg.example.com", "alice")
      assert {:ok, entry} = Control.registrations("reg.example.com")

      # bar `expires_in`, which counts down between the two reads
      assert stable(row) == stable(hd(entry.registrations))
    end

    test "the domain is resolved the way inbound traffic is: alias, any case" do
      assert {:ok, %{domain: "reg.example.com"}} = Control.registrations("REG.EXAMPLE.FR")

      assert {:ok, %{domain: "reg.example.com", aor: "alice"}} =
               Control.registration("reg.example.fr", "alice")
    end

    test "an unserved domain and an unregistered AOR are both :not_found" do
      assert Control.registrations("ghost.example.org") == {:error, :not_found}
      assert Control.registration("ghost.example.org", "alice") == {:error, :not_found}
      assert Control.registration("reg.example.com", "ghost") == {:error, :not_found}
    end

    test "a full user@domain is accepted, but only for the domain it names" do
      assert {:ok, %{aor: "alice"}} =
               Control.registration("reg.example.com", "alice@reg.example.com")

      # …and never silently answered for another domain's AOR
      assert Control.registration("reg.example.com", "alice@other.example.net") ==
               {:error, :not_found}
    end

    test "unregister/3 is per-domain, and says so on an unserved one" do
      assert Control.unregister("ghost.example.org", "alice") == :notfound
      # the fake registrar has no remove/3: the facade default is what comes back
      assert Control.unregister("reg.example.com", "alice") == :notfound
    end

    defp stable(row),
      do: %{row | contacts: Enum.map(row.contacts, &Map.drop(&1, [:expires_in]))}

    test "a binding with no expiry does not crash the rendering" do
      assert {:ok, %{contacts: [c]}} = Control.registration("thin.example.net", "alice")
      assert c.expires_in == nil
      assert c.source == nil
      assert c.transport == nil
    end
  end

  describe "mediaservers/0 + mediaserver/1" do
    # entries as Kelix.Config decodes them (the pool no longer parses TOML)
    @pool [
      %{name: "mcu1", module: :mockup, url: "http://10.0.0.1:8080", enabled: true},
      %{name: "mcu2", module: :mendooze, url: "http://10.0.0.2:8080", enabled: false}
    ]

    # A module that drives media servers, i.e. one exporting `mediaserver/1` — the
    # mcu module does, and holds a control channel whose health is not the pool's.
    defmodule FakeMcu do
      def mediaserver("mcu1"),
        do: {:ok, %{name: "mcu1", status: :up, queue_id: "q-1", client: self()}}

      def mediaserver(_name), do: :error
    end

    setup do
      # The app runs an (empty) Kelix.MediaPool singleton and Control reads it by
      # name: stand a populated one in its place for the duration of the test.
      :ok = Supervisor.terminate_child(Kelix.Supervisor, Kelix.MediaPool)
      on_exit(fn -> Supervisor.restart_child(Kelix.Supervisor, Kelix.MediaPool) end)

      start_supervised!(
        {Kelix.MediaPool,
         pool: @pool, probe: fn e -> e.name == "mcu1" end, first_check_ms: 60_000}
      )

      # deterministic health: probe now rather than waiting for the periodic tick
      :ok = Kelix.MediaPool.check_health()
      :ok
    end

    test "mediaservers/0 lists the pool in order, with the switch and the probe" do
      assert [mcu1, mcu2] = Control.mediaservers()

      assert %{
               name: "mcu1",
               module: :mockup,
               url: "http://10.0.0.1:8080",
               enabled: true,
               healthy: true
             } = mcu1

      # disabled by config, and down as far as the pool's own probe is concerned
      assert %{name: "mcu2", module: :mendooze, enabled: false, healthy: false} = mcu2
    end

    test "mediaserver/1 returns exactly what the list holds for that entry" do
      assert {:ok, mcu1} = Control.mediaserver("mcu1")
      assert mcu1 == hd(Control.mediaservers())
      assert Control.mediaserver("ghost") == {:error, :not_found}
    end

    test "a module driving the server contributes its own view of it" do
      Kelix.Test.Fixtures.with_module("fakemcu", FakeMcu)

      assert {:ok, %{modules: modules}} = Control.mediaserver("mcu1")
      # the module's shape, minus what means nothing outside the node (`client`)
      assert modules == %{"fakemcu" => %{name: "mcu1", status: :up, queue_id: "q-1"}}

      # a server that module does not drive: no entry rather than a fabricated one
      assert {:ok, %{modules: %{}}} = Control.mediaserver("mcu2")
    end
  end

  describe "read + simple verbs" do
    test "status/0 aggregates node + surfaces" do
      s = Control.status()
      assert s.node == node()
      assert s.version == to_string(Application.spec(:kelixip, :vsn))
      assert is_integer(s.uptime_ms)
      assert is_map(s.instances)
      assert is_list(s.media_pool)
      assert is_list(s.modules)
    end

    # It used to read SIP.Scenario.Monitor — elixipp's --monitor store, which the
    # server never starts — so it was always empty and `kelictl stop <id>` had no
    # way to learn an id.
    # Instances of neighbouring tests may still be draining (the pool frees a slot
    # on an async :DOWN), so every assertion here is scoped to its own domain.
    defp spawn_watched(domain) do
      route = %{domain: domain, function: :registrar, script: @waiter, max_calls: nil}
      assert {:accept, pid} = Kelix.InstancePool.accept(route, nil, %{method: :REGISTER})
      on_exit(fn -> send(pid, {:scenario_ctl, :shutdown, :test}) end)
      pid
    end

    defp row_for(domain), do: Enum.find(Control.monitor(), &(&1.domain == domain))

    # The FSM store is fed by casts, so let the first transition land.
    defp await_state(domain) do
      Enum.reduce_while(1..50, nil, fn _i, _acc ->
        case row_for(domain) do
          %{state: s} = row when s != "" -> {:halt, row}
          _ -> Process.sleep(20) && {:cont, nil}
        end
      end)
    end

    test "monitor/0 lists the running instances, with the id `stop` takes" do
      pid = spawn_watched("mon.test")

      assert row = await_state("mon.test")
      assert row.function == :registrar
      assert is_integer(row.id)
      assert row.pid == pid

      # …joined with the FSM view: which state the scenario sits in, and on what
      # event. Reading that is the point of an FSL-driven server.
      assert row.state == "initial_state"
      assert row.scenario != ""

      # the id is usable as advertised
      assert Control.shutdown_scenario(row.id) == :ok
    end

    test "monitor/0 degrades to empty FSM columns rather than failing" do
      spawn_watched("nofsm.test")
      assert row = await_state("nofsm.test")

      # drop the FSM row: the pool still knows the instance, the join must not care
      SIP.Scenario.Monitor.clear(row.id)

      assert row = row_for("nofsm.test")
      assert row.state == ""
      assert row.command == ""
    end

    # kelescope's live monitor: a scenario
    # appearing, changing state and ending must reach the subscriber as
    # `{:kelix_monitor, {:upsert | :remove, _}}`, with no polling.
    test "subscribe_monitor/1 returns the snapshot, then pushes appearance/state/removal" do
      on_exit(fn -> Control.unsubscribe_monitor(self()) end)

      # One call registers AND snapshots. It used to be two — subscribe, then
      # read — which is survivable in that order only, because a change landing
      # between them arrives as a push *and* in the snapshot (a duplicate
      # upsert, idempotent). One call has no order to get wrong; the same
      # contract holds one layer down, on FSL.Monitor.subscribe/1.
      assert snapshot = Control.subscribe_monitor(self())
      assert is_list(snapshot)

      pid = spawn_watched("sub.test")

      # the instance shows up before its first FSM report (empty FSM columns)
      assert_receive {:kelix_monitor, {:upsert, %{domain: "sub.test", id: id} = row}}, 1000
      assert row.function == :registrar
      assert row.pid == pid
      assert row.state == ""

      # …then the FSM row lands, joined onto the same id
      assert_receive {:kelix_monitor, {:upsert, %{id: ^id, state: "initial_state"}}}, 1000

      assert Control.shutdown_scenario(id) == :ok
      assert_receive {:kelix_monitor, {:remove, ^id}}, 1000
    end

    test "subscribe_monitor/1 answers the rows that already exist" do
      on_exit(fn -> Control.unsubscribe_monitor(self()) end)

      pid = spawn_watched("presub.test")
      assert await_state("presub.test")

      # An instance that was running BEFORE anyone subscribed has to be in the
      # snapshot: a subscriber that only saw changes from now on would render an
      # empty table on a busy node.
      rows = Control.subscribe_monitor(self())
      assert row = Enum.find(rows, &(&1.domain == "presub.test"))
      assert row.pid == pid
      assert row.state == "initial_state"
      assert row.function == :registrar
    end

    test "unsubscribe_monitor/1 stops the pushes" do
      Control.subscribe_monitor(self())
      assert Control.unsubscribe_monitor(self()) == :ok

      spawn_watched("unsub.test")

      # Scoped to this test's own domain, like every other assertion in this
      # block. An instance of a neighbouring test may still be draining — the
      # pool frees a slot on an async :DOWN, and `on_exit` shuts those
      # instances down after their own test has ended — so its
      # `{:remove, id}`, queued inside the brief window this test IS
      # subscribed, says nothing about whether the subscription is still live.
      # Our own instance appearing would.
      refute_receive {:kelix_monitor, {:upsert, %{domain: "unsub.test"}}}, 200
    end

    # kelescope's live domain list: an
    # instance appearing/ending must push that domain's active-calls count,
    # with no polling. The registrations half lives in the registrar module
    # (apps/kelix_modules/test/registrar_test.exs) — nothing here to load it.
    test "subscribe_domain_counters/1 pushes active-calls changes as instances come and go" do
      on_exit(fn -> Control.unsubscribe_domain_counters(self()) end)

      assert snapshot = Control.subscribe_domain_counters(self())
      assert is_list(snapshot)

      pid = spawn_watched("counters.test")
      assert_receive {:kelix_domain_counter, "counters.test", :active_calls, 1}, 1000

      send(pid, {:scenario_ctl, :shutdown, :test})
      assert_receive {:kelix_domain_counter, "counters.test", :active_calls, 0}, 1000
    end

    test "unsubscribe_domain_counters/1 stops the pushes" do
      Control.subscribe_domain_counters(self())
      assert Control.unsubscribe_domain_counters(self()) == :ok

      spawn_watched("unsub-counters.test")
      refute_receive {:kelix_domain_counter, _, _, _}, 200
    end

    # Regression: `log-level debug` answered :ok while nothing showed up in the
    # console or elixip.log. Setting the primary level alone leaves every sink on
    # its own compiled-in level (console at :warning, the file backend at :info),
    # so the level has to reach the sinks too — same rule as [log].level at boot.
    # Capturing the log removes the :default handler for the duration of the test,
    # and this one reads it.
    @tag capture_log: false
    test "set_log_level/1 applies a valid level to the sinks and rejects a bad one" do
      prev = Logger.level()
      {:ok, %{level: prev_sink}} = :logger.get_handler_config(:default)

      on_exit(fn ->
        :logger.update_handler_config(:default, :level, prev_sink)
        Logger.configure(level: prev)
      end)

      assert Control.set_log_level("debug") == :ok
      assert Logger.level() == :debug
      assert {:ok, %{level: :debug}} = :logger.get_handler_config(:default)
      assert Control.set_log_level("nope") == {:error, :invalid_level}
    end

    test "reload_domains/0 needs a configured path" do
      prev = Application.get_env(:kelixip, :domains_path)
      Application.delete_env(:kelixip, :domains_path)
      on_exit(fn -> if prev, do: Application.put_env(:kelixip, :domains_path, prev) end)

      assert Control.reload_domains() == {:error, :no_domains_path}
    end

    # `kelictl reload-all` and `systemctl reload` are the same call: what it applies,
    # what it refuses, and what it deliberately leaves for a restart.
    test "reload_all/0 applies a servable config and says at which version" do
      script = Path.join(__DIR__, "support/scripts/valid_registrar.exs")

      use_domains("""
      [[domain]]
      name = "reloadall.example.com"

      [domain.registrar]
      script = "#{script}"
      """)

      report = Control.reload_all()

      assert report.domains == :ok
      assert Control.reload_ok?(report)
      assert report.version > 0
      # the referenced script is loaded, so no inbound call has to compile it
      assert Map.has_key?(report.scripts, script)
    end

    test "reload_all/0 rejects the whole reload on a script that is not servable" do
      use_domains("""
      [[domain]]
      name = "reloadall.example.com"

      [domain.registrar]
      script = "#{Path.join(__DIR__, "support/scripts/no_shutdown.exs")}"
      """)

      report = Control.reload_all()

      assert {:error, message} = report.domains
      assert message =~ "cooperative shutdown"
      refute Control.reload_ok?(report)
      # the stages after the domains file are not attempted: no half-applied config
      assert report.scripts == %{}
      assert report.modules == %{}
    end

    test "reload_all/0 with no configured domains.toml is a clean refusal" do
      prev = Application.get_env(:kelixip, :domains_path)
      Application.delete_env(:kelixip, :domains_path)
      on_exit(fn -> if prev, do: Application.put_env(:kelixip, :domains_path, prev) end)

      report = Control.reload_all()
      assert report.domains == {:error, :no_domains_path}
      refute Control.reload_ok?(report)
    end

    test "reload_ok?/1 ignores a skipped module and fails on a failed one" do
      base = %{domains: :ok, version: 1, scripts: %{}, modules: %{}}

      assert Control.reload_ok?(%{base | modules: %{"mcu" => {:skipped, :restart_required}}})
      assert Control.reload_ok?(%{base | modules: %{"registrar" => :unchanged}})
      refute Control.reload_ok?(%{base | modules: %{"registrar" => {:error, :not_configured}}})
      refute Control.reload_ok?(%{base | domains: {:error, :no_domains_path}})
    end

    test "reload_script/2 reports a per-name result" do
      res = Control.reload_script(["does-not-exist"])
      assert match?({:error, _}, res["does-not-exist"])
    end

    test "shutdown_scenario/1 on an unknown id" do
      assert Control.shutdown_scenario(999_999) == {:error, :not_found}
    end

    # kelescope confirms this action and requires an admin name before sending it
    # — traced here, not merely returned.
    test "shutdown_scenario/2 traces the admin name in this node's own logs" do
      spawn_watched("stop-admin.test")
      assert row = await_state("stop-admin.test")

      log =
        capture_log(fn ->
          assert Control.shutdown_scenario(row.id, "jdoe") == :ok
        end)

      assert log =~ "shutdown_scenario #{row.id} by admin=jdoe: :ok"
    end

    test "shutdown_scenario/2 traces an unknown id too" do
      log =
        capture_log(fn ->
          assert Control.shutdown_scenario(999_999, "jdoe") == {:error, :not_found}
        end)

      assert log =~ "by admin=jdoe"
      assert log =~ ":not_found"
    end

    test "mediaserver_toggle/2 on an unknown MCU" do
      assert Control.mediaserver_toggle("ghost", false) == {:error, :unknown}
    end

    test "graceful_shutdown/0 drains without stopping the VM when suppressed" do
      Application.put_env(:kelixip, :graceful_stop, false)
      # 0 keeps the whole sequence synchronous (and leaves no Task sleeping through
      # the rest of the suite); the drain window is exercised in its own test below.
      Application.put_env(:kelixip, :drain_wait_ms, 0)

      on_exit(fn ->
        Application.delete_env(:kelixip, :graceful_stop)
        Application.delete_env(:kelixip, :drain_wait_ms)
        Control.undrain()
      end)

      assert Control.graceful_shutdown() == :ok
      # The node took itself out of the upstream rotation before tearing anything down.
      assert Control.draining?()
    end

    test "drain/0 and undrain/0 flip what the OPTIONS ping is answered" do
      on_exit(fn -> Control.undrain() end)

      refute Control.draining?()
      assert {:reply, 200, _, _} = Kelix.Options.on_options(%{method: :OPTIONS}, self())

      assert Control.drain() == :ok
      assert Control.draining?()

      # This is the whole point of draining: upstream stops sending, nothing in flight
      # is touched.
      assert {:reply, 503, _, []} = Kelix.Options.on_options(%{method: :OPTIONS}, self())

      assert Control.undrain() == :ok
      assert {:reply, 200, _, _} = Kelix.Options.on_options(%{method: :OPTIONS}, self())
    end

    test "module_command/3 on an unknown module" do
      assert Control.module_command("ghost", "do", %{}) == {:error, :unknown_module}
    end
  end

  describe "run_script/3 (a script started on demand)" do
    setup do
      %{dir: dir} =
        Kelix.Test.Fixtures.serve_domains("""
        [[domain]]
        name = "run.example.com"
        aliases = ["run.example.fr"]
        max_calls = 1
        """)

      File.cp!(Path.join(__DIR__, "support/scripts/launched.exs"), Path.join(dir, "launched.exs"))
      Kelix.Test.Fixtures.with_script_dir(dir)
      Process.register(self(), :kelix_launch_test)

      on_exit(fn ->
        for row <- Control.monitor(),
            row.domain == "run.example.com",
            do: Control.shutdown_scenario(row.id)
      end)

      :ok
    end

    test "the instance runs on the domain, with its args and no dialog" do
      assert {:ok, %{id: id}} =
               Control.run_script("launched.exs", "run.example.fr", %{"to" => "+33977190504"})

      # resolved like inbound traffic — an alias names the domain
      assert_receive {:launched, %{"to" => "+33977190504"}, "run.example.com", nil}, 2_000

      assert %{function: :run, script: "launched.exs"} =
               Enum.find(Control.monitor(), &(&1.id == id))

      assert Control.shutdown_scenario(id) == :ok
    end

    test "it counts in the domain's max_calls" do
      assert {:ok, _} = Control.run_script("launched.exs", "run.example.com")
      assert_receive {:launched, %{}, _, _}, 2_000

      capture_log(fn ->
        assert {:error, {:rejected, 503, _}} =
                 Control.run_script("launched.exs", "run.example.com")
      end)
    end

    test "a name, never a path" do
      for name <- ["../launched.exs", "/etc/passwd", ".hidden.exs", ""] do
        assert Control.run_script(name, "run.example.com") == {:error, :bad_script_name}
      end
    end

    test "an unknown domain, a script that does not load" do
      assert Control.run_script("launched.exs", "nowhere.test") == {:error, :not_found}

      capture_log(fn ->
        assert {:error, {:script, _}} = Control.run_script("missing.exs", "run.example.com")
      end)
    end

    test "kelictl run: name=value tokens become the args" do
      {0, text} =
        Kelix.Control.CLI.run(
          ["run", "launched.exs", "run.example.com", "to=+33977190504"],
          node()
        )

      assert text =~ ~r/instance \d+ started/
      assert_receive {:launched, %{"to" => "+33977190504"}, _, _}, 2_000

      assert {2, _} =
               Kelix.Control.CLI.run(["run", "launched.exs", "run.example.com", "oops"], node())
    end
  end

  # Point the node's `domains_path` at a temporary file for one test, and put back
  # whatever the rest of the suite expects afterwards.
  defp use_domains(content) do
    prev = Application.get_env(:kelixip, :domains_path)
    # written but not reloaded: reload_all/0 is the subject, so it does the loading
    %{path: path} = Kelix.Test.Fixtures.write_domains(content)
    Application.put_env(:kelixip, :domains_path, path)

    on_exit(fn ->
      if prev,
        do: Application.put_env(:kelixip, :domains_path, prev),
        else: Application.delete_env(:kelixip, :domains_path)
    end)

    path
  end
end
