# RemDesk RMM

**Early-stage Linux monitoring agent written in Go.**

RemDesk RMM is a separate open-core project from [RemDesk](https://github.com/nikbibamon/remdesk).
The current v0.1 prototype is a local monitoring agent: it collects system inventory and metrics,
evaluates configurable thresholds, and emits structured JSON/JSONL output.

It does **not** open network connections, expose sockets, execute shell commands, or manage a
fleet yet. Fleet management, remote remediation, and the TVIJO cloud surface are on the
[roadmap](ROADMAP.md) and are not available in this release.

## Build

Requirements: Go 1.22 or newer. No third-party modules.

```bash
make build
# or
go build -o bin/remdeskrmm ./cmd/remdeskrmm
```

Cross-compilation uses the standard Go toolchain:

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o bin/remdeskrmm-linux-amd64 ./cmd/remdeskrmm
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o bin/remdeskrmm-linux-arm64 ./cmd/remdeskrmm
```

## Commands

```bash
bin/remdeskrmm version
bin/remdeskrmm inventory
bin/remdeskrmm metrics
bin/remdeskrmm check   --config examples/policy.json
bin/remdeskrmm run     --config examples/policy.json --interval 30s
bin/remdeskrmm run     --config examples/policy.json --once
```

| Command | Output |
|---|---|
| `version` | Build metadata (`remdeskrmm/version/v1`) |
| `inventory` | Hostname, OS, kernel, arch, CPU count, total memory (`remdeskrmm/inventory/v1`) |
| `metrics` | Load averages, uptime, memory usage, disk usage (`remdeskrmm/metrics/v1`) |
| `check` | Threshold checks as JSON (`remdeskrmm/check/v1`) plus exit code |
| `run` | One JSON event per tick as JSONL (`remdeskrmm/event/v1`) |

`check` exit codes:

| Code | Meaning |
|---|---|
| `0` | All configured checks are `ok` |
| `1` | At least one configured check is `warn` |
| `2` | At least one configured check is `unknown`, or the command/config failed |

`run` keeps emitting events until interrupted with SIGINT/SIGTERM. `--once` emits one event and
exits.

## Policy file

```json
{
  "schema": "remdeskrmm/policy/v1",
  "thresholds": {
    "load1_per_cpu_warn": 1.5,
    "memory_used_pct_warn": 85,
    "disk_used_pct_warn": 85,
    "disk_path": "/"
  }
}
```

A configured check is `warn` when its value is **at or above** the threshold. `disk_path`
defaults to `/`. Duplicate keys, unknown fields, a wrong schema, non-positive thresholds, or
percentages above 100 are rejected.

Overall status precedence: `unknown` outranks `warn`, and `warn` outranks `ok`. The
`load1_per_cpu` value is rounded to two decimals before comparison; memory and disk percentages
are also reported rounded to two decimals.

## Measurement rules

- An unavailable metric is `null` in JSON and listed in `errors`; it is never replaced by zero.
- `check` reports `unknown` when a configured metric could not be collected, and exits with code 2.
- Sources by command:
  - `inventory`: hostname, `os-release` (`/etc/os-release` by default),
    `/proc/sys/kernel/osrelease`, `/proc/meminfo`;
  - `metrics`: `/proc/loadavg`, `/proc/uptime`, `/proc/meminfo`, and `statfs` for `disk_path`;
  - `check`: policy JSON file plus the same `/proc` and `statfs` sources;
  - `run`: same sources as `check`, emitted as JSONL events.
- `disk_path` may point to a local or network-mounted filesystem; `statfs` is a kernel
  filesystem-status call and does not open a socket itself, though a network mount may involve
  network filesystem traffic.
- The agent does not require root, opens no network connections, and does not execute commands.
- `check` output reports collection problems in `collection_errors`; `run` events include the
  same `errors` array inside `metrics`.
- Output is deterministic JSON with explicit schema identifiers; fixtures under `testdata/`
  cover parsing, missing data, duplicate policy keys, malformed numbers, and threshold boundaries.

## Project layout

```text
cmd/remdeskrmm/       CLI entry point
internal/inventory/   host inventory
internal/metrics/     local metrics collection
internal/policy/      threshold config and evaluation
internal/monitor/     periodic JSONL event loop
internal/procfs/      /proc parsing helpers
examples/policy.json  example threshold config
testdata/             synthetic /proc and os-release fixtures
```

## Security

See [SECURITY.md](SECURITY.md). The v0 agent has no listener, no outbound transport, and no
command execution surface.

## License

Apache-2.0. See [LICENSE](LICENSE).
