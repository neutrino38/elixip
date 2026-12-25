# SIP.Test.Wait lives with the shared library's tests; the umbrella apps reach
# across for it the same way registrar_test.exs reaches for the captured
# SIP-REGISTER-REBIND fixture.
Code.require_file("../../elixip2/test/support/wait.exs", __DIR__)

# dispatch_test compiles support/scripts/no_shutdown.exs as a route script at
# test-compile time and the reload suites load it again at runtime — reloading
# is the behaviour under test, the second definition is not a bug. Silence the
# "redefining module" warnings this intentional reload produces.
Code.compiler_options(ignore_module_conflict: true)
Code.require_file("support/fixtures.exs", __DIR__)
Code.require_file("support/app_boot.exs", __DIR__)
Kelix.Test.AppBoot.ensure_started!()

Code.require_file("../../elixip2/test/support/test_pki.exs", __DIR__)

ExUnit.start(exclude: if(Elixip.Test.PKI.available?(), do: [:skip], else: [:skip, :needs_pki]))

Code.require_file("../../elixip2/test/support/test_log.exs", __DIR__)
SIP.Test.Log.setup()
