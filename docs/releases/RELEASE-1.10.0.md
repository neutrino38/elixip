# Release 1.10.0

2026-12-15 — since 1.9.1 (2026-11-16). Theme: the ACD — a new `queue` module
that distributes calls to logged-in agents, with its reference scripts, its
packaging and its kelictl commands — plus P0 metrics and security bumps.

## The `queue` module (ACD)

New subpackage `kelixip-mod-queue` (RPM and deb). Load it with `[module.queue]`
next to `registrar`, `presence` and `dialog_state`; `validate_config/1` refuses
the block when one of the three is missing. Queues, members and agents live in
memory by default, or in `queue_file` when set.

- **Agents**: login/logout with one `agent_login`/`agent_logout` pair, driven by
  `register-agent.exs` and `subscribe-agent.exs`.
- **Distribution**: `Kelix.Mod.Queue` is a `TargetProvider`. A script hands a
  call to a queue with `Queue.peer/2` (`{:error, :unknown_queue | :empty | :down | :timeout}`)
  and walks the hunt (`fork: :serial`, `notify_progress: true`). In elixip2, a
  target may be a rung carrying an AOR per attempt.
- **Push**: `Kelix.Control.subscribe_queues/2` and the `{:kelix_queues, …}`
  events tell a script what the queues are doing.
- **Reference script** `acd.exs`: ringback, then the hunt the queue drives.
- **Waiting media** `acd-media.exs`: the `183` + prompt form of the ACD script.
- **Announcements**: `182 Queued` with the wait estimate in the reason and in
  the XML body.
- **Autopause**: an agent who lets a call ring out is paused by the queue.
- **Auth block**: `Queue.SBB.queue()` and `queue-with-auth.exs` put a PIN (or
  any check) in front of a queue.
- Modules now start in dependency order at boot — the queue was skipped before.

`kelictl queue …` commands are space-separated sub-commands. A waiting call's row
now carries the caller's From AOR and the offered agent, and a ring timeout's
`487` is no longer relayed to the caller.

## kelictl

- A bare `slug@domain` token binds the domain and the slug of a module command.
- Completion: a module argument may declare its value vocabulary.

## Metrics P0

`build_info`, a `503` on scrape, a security counter, and dispatch/instance
metrics.

## Security

`mint` upgraded for six CVEs; `db_connection`, `decimal`, `hex_core`, `hpax`
and `plug` bumped to patched versions.

## Upgrading

1. `dnf upgrade kelixip kelixip-mod-*` — upgrade the modules together, they
   come from the same build. The new `kelixip-mod-queue` installs with them.
2. Add `[module.queue]` (with `registrar`, `presence`, `dialog_state`) to
   `/etc/kelixip/config.toml` to enable the ACD; scenario scripts that use a
   queue declare `config(uses_modules: [:queue])`.
3. `systemctl restart kelixip`.
