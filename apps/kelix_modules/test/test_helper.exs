# Route ";unittest=…" R-URIs to the mockup transport (see SIP.Transport.Selector
# and apps/elixip2/test/support/transport_mockup.ex). The module is compiled with
# :elixip2 in the :test env, but the app env is per-run, so each app's suite sets
# it for itself.
Application.put_env(:elixip2, :unittest_transport, SIP.Test.Transport.Mockup)

# Same as the other apps' test_helpers: the suites deliberately recompile the
# same operator scripts (registrar-presence.exs, mcu.exs, direct-call.exs)
# within one VM — the reload is the behaviour under test — so silence the
# "redefining module" noise without touching the loaders.
Code.compiler_options(ignore_module_conflict: true)

Code.require_file("support/mcu_stub.exs", __DIR__)
Code.require_file("support/sql_engines.exs", __DIR__)
Code.require_file("support/silo_memory_store.exs", __DIR__)
Code.require_file("support/silo_store_contract.exs", __DIR__)
Code.require_file("support/conversation_memory_store.exs", __DIR__)
Code.require_file("support/conversation_store_contract.exs", __DIR__)
Code.require_file("support/speech_server_stub.exs", __DIR__)
Code.require_file("../../elixip2/test/support/wait.exs", __DIR__)
Code.require_file("../../kelixip/test/support/fixtures.exs", __DIR__)
Code.require_file("../../kelixip/test/support/app_boot.exs", __DIR__)
Kelix.Test.AppBoot.ensure_started!()

# Hermetic script_dir for the whole suite. A script NAME resolves in
# `script_dir` and nowhere else, and the SipServers suites launch their remote
# AOR watchers ("watch-remote-aor.exs") there — so what the directory holds
# decides how those launches fail. The CI runner carries a stale
# /usr/share/kelixip install: its script exists, is compiled on every launch
# attempt, and is then refused — this suite registers no [module.presence] — and
# the seconds each compile takes are spent inside the SipServers GenServer,
# long enough to time its aor.add control call out. On a host without the
# directory the launch fails fast on :enoent and the same suite is green. No
# test here loads a script by name, so an empty directory makes every launch
# fail fast and identically on every host. Put back at the end of the suite:
# the umbrella runs the four suites in one VM.
empty_scripts = Path.join(System.tmp_dir!(), "kelix_modules_hermetic_scripts")
File.mkdir_p!(empty_scripts)
prev_scripts = :sys.get_state(Kelix.ScriptRegistry).script_dir
:sys.replace_state(Kelix.ScriptRegistry, &%{&1 | script_dir: empty_scripts})
ExUnit.after_suite(fn _result ->
  :sys.replace_state(Kelix.ScriptRegistry, &%{&1 | script_dir: prev_scripts})
  File.rm_rf(empty_scripts)
end)

ExUnit.start(exclude: [:skip])

Code.require_file("../../elixip2/test/support/test_log.exs", __DIR__)
SIP.Test.Log.setup()
