defmodule Kelixip.MixProject do
  use Mix.Project

  # The kelixip server application (design docs/design/DESIGN-KELIXIP.md).
  # Built on the shared :elixip2 SIP stack. Delivered as an OTP release
  # (`mix release kelixip`); the `kelictl` control CLI ships inside that release.
  def project do
    [
      app: :kelixip,
      version: "1.10.3",
      elixir: "~> 1.15",
      # Umbrella: share the root _build / config / deps / lockfile
      build_path: "../../_build",
      config_path: "../../config/config.exs",
      deps_path: "../../deps",
      lockfile: "../../mix.lock",
      start_permanent: Mix.env() == :prod,
      # SPDX id of the Business Source License 1.1 (see LICENSE.md). Read by
      # `mix sbom.cyclonedx` to license this component in the SBoM.
      package: [licenses: ["BUSL-1.1"]],
      deps: deps(),
      releases: releases()
    ]
  end

  def application do
    [
      extra_applications: [:logger, :crypto],
      mod: {Kelix.Application, []}
    ]
  end

  defp deps do
    [
      # The shared SIP stack + FSL + media.
      {:elixip2, in_umbrella: true},
      # Declarative config parser (config.toml / domains.toml). 
      {:toml, "~> 0.7"},
      # SQL drivers for the auth_db module 
      {:myxql, "~> 0.7"},
      # 0.23.1 floor: fixes CVE-2026-139965 (CPU exhaustion in numeric encoding)
      {:postgrex, "~> 0.23.1"},
      # Same public root bundle as socket2 for verified outbound SQL TLS. A
      # private ssl_ca_cert_file replaces this store; it is never unioned with it.
      {:certifi, "~> 2.18"},
      # REST control API (design §10.3): a Plug.Router served by Bandit.
      # 1.21.0 floor: fixes CVE-2026-155471 (local reads of Plug.Upload temp files),
      # and retains the 1.20.4 fix for CVE-2026-120287.
      {:plug, ">= 1.21.0 and < 2.0.0"},
      {:bandit, "~> 1.5"},
      # Observability (design §11): :telemetry events → Prometheus. The `_core`
      # /health ourselves over the existing Bandit, no second HTTP stack.
      {:telemetry, "~> 1.2"},
      {:telemetry_metrics, "~> 1.0"},
      {:telemetry_metrics_prometheus_core, "~> 1.1"}
    ]
  end

  # `mix release kelixip` -> _build/prod/rel/kelixip with embedded ERTS.
  defp releases do
    [
      kelixip: [
        version: "1.10.3",
        applications: [kelixip: :permanent],
        include_executables_for: [:unix]
      ]
    ]
  end
end
