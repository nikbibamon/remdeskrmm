# RemDesk RMM

**Early-stage Linux monitoring agent and fleet observation prototype written in Go.**

RemDesk RMM is a separate open-core project from [RemDesk](https://github.com/nikbibamon/remdesk).
The current observation prototype has two modes in one static binary:

- **local commands** (`version`, `inventory`, `metrics`, `check`, `run`) collect host data and
  thresholds without opening any network connection;
- **fleet observation** (`server`, `agent`) adds a Go control plane, node identity, outbound
  HTTPS heartbeats, a bounded local queue, metric history, threshold alerts with acknowledgement,
  and inventory diffs.

It does **not** execute shell commands, provide remote desktop/file management, patch
installation, or run a multi-tenant production fleet yet. Planned work is on the
[roadmap](ROADMAP.md). The P2 preparation adds read-only apt/dpkg patch visibility, runbook
dry-run policies with a local STOP latch, and a read-only status/runbooks contract for the
PWA; it still executes no commands.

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
bin/remdeskrmm server  --admin-token-file var/admin.token --policy examples/policy.json \
                       --state-dir var/controlplane --addr 127.0.0.1:8091
bin/remdeskrmm agent   --server https://rmm.example.com --node-id web-1 \
                       --token-file var/node.token --once
bin/remdeskrmm patches --root /
bin/remdeskrmm runbook validate --policy runbooks.json
bin/remdeskrmm runbook dry-run --policy runbooks.json --runbook nginx-check \
                       --targets targets.json --stop-file var/STOP
```

| Command | Output / role |
|---|---|
| `version` | Build metadata (`remdeskrmm/version/v1`) |
| `inventory` | Hostname, OS, kernel, arch, CPU count, total memory (`remdeskrmm/inventory/v1`) |
| `metrics` | Load averages, uptime, memory/disk usage, process names, listening TCP ports (`remdeskrmm/metrics/v1`) |
| `check` | Threshold and required-process/port checks as JSON (`remdeskrmm/check/v1`) plus exit code |
| `run` | One JSON event per tick as JSONL (`remdeskrmm/event/v1`) |
| `server` | Control-plane API over HTTP (prefer TLS or a TLS reverse proxy) |
| `agent` | Outbound HTTPS heartbeat sender with bounded local queue |
| `audit verify --file <path>` | Verify the control-plane hash-chained audit log (`remdeskrmm/audit_verify/v1`) |
| `patches` | Read-only package update inventory from local dpkg/apt metadata (`remdeskrmm/patches/v1`) |
| `runbook validate` / `runbook dry-run` | Validate fixed-argv runbook policy or print deterministic dry-run plan (`remdeskrmm/runbook_plan/v1`); never executes |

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
    "disk_path": "/",
    "required_processes": ["nginx", "sshd"],
    "required_ports": [443, 8080]
  }
}
```

A configured check is `warn` when its value is **at or above** the threshold. `disk_path`
defaults to `/`. `required_processes` checks process `comm` names visible under `/proc`;
`required_ports` checks TCP LISTEN ports from `/proc/net/tcp` and `/proc/net/tcp6`. Missing
processes or ports are `warn`, never silently healthy. Duplicate keys, unknown fields, a wrong
schema, non-positive thresholds, percentages above 100, empty/whitespace process names,
duplicate process/port entries, and ports outside `1..65535` are rejected.

Overall status precedence: `unknown` outranks `warn`, and `warn` outranks `ok`. The
`load1_per_cpu` value is rounded to two decimals before comparison; memory and disk percentages
are also reported rounded to two decimals.

## Fleet observation (server + agent)

The control plane stores state in JSON under `--state-dir` (`state.json`, `metrics.jsonl`,
`audit.jsonl`); no database or third-party Go module is required. Admin, optional read-only,
and node tokens must live in files with no group/other permissions (`0600` checker on startup
and per send). Node tokens are stored only as SHA-256 hashes; the plaintext token is returned
once on creation or rotation. The audit file is opened append-only, verified before the server
starts, and verified again by the audit endpoint/CLI; a tampered chain fails verification.

```bash
# 1. Admin/read token and policy
head -c 32 /dev/urandom | base64 > var/admin.token && chmod 600 var/admin.token
head -c 32 /dev/urandom | base64 > var/read.token && chmod 600 var/read.token
# 2. Start control plane (add -tls-cert/-tls-key for native HTTPS; otherwise put it behind TLS)
./bin/remdeskrmm server -addr 127.0.0.1:8091 -state-dir var/controlplane \
  -admin-token-file var/admin.token -read-token-file var/read.token \
  -policy examples/policy.json

# 3. Enroll a node (returns token once) and save it with 0600
curl -sS -X POST http://127.0.0.1:8091/api/v1/nodes \
  -H "Authorization: Bearer $(cat var/admin.token)" \
  -H 'Content-Type: application/json' -d '{"id":"web-1","name":"Web 1"}'
# save the returned "token" to var/node.token, then:
chmod 600 var/node.token

# 4. Run the agent (HTTPS is required; -ca-file for a private CA)
./bin/remdeskrmm agent -server https://rmm.example.com -node-id web-1 \
  -token-file var/node.token -queue-file var/agent-queue.jsonl -once
```

API auth: `GET` routes and `POST /mcp` accept admin or optional read-only token; mutation
routes (`POST /api/v1/nodes`, rotate/revoke, alert ack) require admin. Heartbeat requires a
node token.

| Method and path | Purpose |
|---|---|
| `POST /api/v1/nodes` | Create node; returns plaintext token once (admin) |
| `GET /api/v1/nodes` | List nodes with online/offline status, latest metrics and active alert count |
| `GET /api/v1/nodes/{id}` | Node detail, inventory changes and alerts |
| `GET /api/v1/nodes/{id}/metrics?limit=N` | Recent metric history (default 100, max 1000) |
| `POST /api/v1/nodes/{id}/rotate-token` | Rotate token; old token stops working (admin) |
| `DELETE /api/v1/nodes/{id}/token` | Revoke node token (admin) |
| `POST /api/v1/heartbeat` | Node heartbeat (node bearer token, HTTPS) |
| `GET /api/v1/alerts?status=firing\|resolved&node_id=...` | List threshold alerts |
| `POST /api/v1/alerts/{id}/ack` | Acknowledge a firing alert (`{\"actor\":\"...\"}`) (admin) |
| `GET /api/v1/audit?limit=N` | Recent hash-chained audit entries (default 100, max 1000) |
| `GET /api/v1/audit/verify` | Verify sequence, previous-link and entry hashes; reports `valid`/`error` |
| `GET /api/v1/status` | Read-only operator summary: `status`, `stop_active`, node/patch/alert/audit counts (admin or read-only token) |
| `GET /api/v1/runbooks` | Read-only loaded runbook policies and `stop_active`; never executes (admin or read-only token) |
| `POST /mcp` | Read-only MCP JSON-RPC endpoint (admin or read-only token) |

### Read-only MCP endpoint

`POST /mcp` implements MCP JSON-RPC methods `initialize`, `ping`, `tools/list` and
`tools/call` with protocol version `2024-11-05`. All tools are read-only; there is no
mutation, shell or remote execution tool. Responses are JSON (`application/json`), not SSE.

```bash
curl -sS http://127.0.0.1:8091/mcp \
  -H "Authorization: Bearer $(cat var/read.token)" \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

Tools: `rmm_nodes_list`, `rmm_node_get`, `rmm_alerts_list`, `rmm_metrics_history`,
`rmm_audit_list`, `rmm_audit_verify`. Tool results are returned in MCP `content[].text` as
JSON; tool-level validation errors set `isError: true`.

Behaviour:
- The agent requires an `https://` server URL, verifies certificates, and supports `-ca-file`
  for a private CA. There is no insecure-skip switch.
- On delivery failure the heartbeat is appended to a bounded queue (`-max-queue`, default 100,
  oldest dropped). Queued heartbeats are flushed in order on the next successful run.
- Server evaluates the policy file on each heartbeat and records alert transitions
  (`firing` → `resolved`) with timestamp, value, threshold and detail; `unknown` is an alert,
  not a healthy state.
- Process names and TCP listening ports are collected by the agent and sent with heartbeats;
  required-process/port policy checks are evaluated by the server like threshold checks.
- Inventory changes are computed field-by-field against the previous snapshot.
- Audit log records node create/rotate/revoke, alert firing/resolved transitions and acks as
  JSONL with `seq`, `prev_hash` and `hash`; `audit verify` / `GET /api/v1/audit/verify` detects
  edits or reordering. It is a local hash chain, not an external anchor: a host administrator
  who rewrites the whole file can forge a new consistent chain until checkpoints are anchored.
- Optional read-only token cannot create/rotate/revoke nodes, ack alerts or call any MCP
  mutation (MCP has read-only tools only). It must be a separate file and differ from admin.
- Current limits: single-tenant control plane, two static roles only (no per-user accounts/SSO),
  no PostgreSQL/scale benchmark, no shell/remote execution, no remote patch installation/RDP/file
  manager. P2 is preparation only: runbooks are policy+**dry-run** (no execution), and patch
  visibility parses apt/dpkg metadata only (RPM/dnf databases are unsupported and reported as
  `unknown`). JSON state is for the observation prototype, not a multi-tenant production store.

## P2 read-only preparation

### Read-only patch visibility (apt/dpkg)

`patches --root <dir>` reads `var/lib/dpkg/status` and apt `var/lib/apt/lists/*Packages`
lists (plain or `.gz`) without a shell, network or writes. It emits schema
`remdeskrmm/patches/v1` with `status` (`ok` or `unknown`), `manager` (`apt` or `unknown`),
`installed_packages`, `update_count`, sorted `updates_available` and `errors`.
`status=unknown` covers missing metadata, unreadable files or unsupported `.lz4/.xz/.bz2`
lists; `updates_available` is then an empty array, never a fabricated healthy zero. The
`patches` command exits 2 when status is `unknown` (the JSON is still printed).

`agent --patch-root <dir>` (default `/`; empty disables) includes the optional read-only
patch summary in heartbeats. The control plane validates its schema/counts, stores
`latest_patches` per node and exposes it via node GET/list and the read-only MCP node tool.
`GET /api/v1/status` reports `patch_known_nodes`, `patch_unknown_nodes` and
`patch_updates_total` (unknown nodes are not counted as zero). RPM/dnf databases are not
parsed by this stdlib-only no-shell collector and must be treated as `unknown`.

### Runbook dry-run, STOP and idempotency

Runbook policies use schema `remdeskrmm/runbook-policy/v1` with fixed `argv` arrays and
node `groups` (no shell strings, no caller-supplied argv override):

```json
{"schema":"remdeskrmm/runbook-policy/v1","runbooks":[
  {"id":"nginx-check","description":"Validate nginx config",
   "argv":["/usr/bin/nginx","-t"],"groups":["web"],"timeout_seconds":30}
]}
```

`runbook validate --policy <file>` validates the policy fail-closed (strict JSON, duplicate
keys/unknown fields rejected, unique ids, absolute clean `argv[0]`, safe arguments, valid
groups, timeout 1..3600). `runbook dry-run --policy <file> --runbook <id> --targets
<targets.json> [--applied-file <ledger.json>] [--stop-file <path>]` emits a deterministic
sequential plan (`remdeskrmm/runbook_plan/v1`): targets are sorted by node id, group
mismatches are `skipped_group_mismatch`, already applied keys are
`skipped_already_applied`, and an active local STOP file blocks every node with
`blocked_stop`. `executed` is always `false`; the package contains no shell/exec code.
Idempotency keys are `sha256` over runbook id + node id + fixed argv.

The server loads an optional `-runbook-policy <file>` for read-only display and uses
`-stop-file <path>` (default `<state-dir>/STOP`) as the local STOP latch. Creating that file
locally makes `/healthz` report `stop_active:true`, `/api/v1/status` report
`status:"stopped"`, and `/api/v1/runbooks` report `stop_active:true`. No remote endpoint
executes runbooks or toggles STOP.

### Health, status and PWA contract

`GET /healthz` stays public and now reports `{"status":"ok","stop_active":<bool>}`.
`GET /api/v1/status` (admin or read-only token) returns schema `remdeskrmm/status/v1` with
`status`, `stop_active`, `nodes_total`, `nodes_online`, `alerts_firing`, `runbook_policies`,
`patch_known_nodes`, `patch_unknown_nodes`, `patch_updates_total`, `audit_valid`,
`audit_entries` and `server_time`. `GET /api/v1/runbooks` returns schema
`remdeskrmm/runbooks/v1` with the loaded policies and `stop_active`. Both are read-only;
admin/read roles and the six-tool read-only MCP surface are unchanged. The exact PWA
integration contract is in [docs/PWA_INFRA_CONTRACT.md](docs/PWA_INFRA_CONTRACT.md); it is a
contract only (no changes to the PWA repository or the wB7 branch).

## Measurement rules

- An unavailable metric is `null` in JSON and listed in `errors`; it is never replaced by zero.
- `check` reports `unknown` when a configured metric could not be collected, and exits with code 2.
- Sources by command:
  - `inventory`: hostname, `os-release` (`/etc/os-release` by default),
    `/proc/sys/kernel/osrelease`, `/proc/meminfo`;
  - `metrics`: `/proc/loadavg`, `/proc/uptime`, `/proc/meminfo`, `/proc/*/comm`, `/proc/net/tcp`,
    `/proc/net/tcp6`, and `statfs` for `disk_path`;
  - `check`: policy JSON file plus the same `/proc` and `statfs` sources;
  - `run`: same sources as `check`, emitted as JSONL events;
  - `agent`: same local sources, sent as HTTPS heartbeats to the configured control plane.
- `disk_path` may point to a local or network-mounted filesystem; `statfs` is a kernel
  filesystem-status call and does not open a socket itself, though a network mount may involve
  network filesystem traffic.
- Local commands (`version`, `inventory`, `metrics`, `check`, `run`) open no network connections.
  `agent` makes outbound HTTPS connections only to its configured control plane. None of the
  commands require root or execute shell commands.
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
internal/controlplane/ fleet API, node tokens, alerts, inventory diffs
internal/auditlog/    hash-chained JSONL audit log and verifier
internal/agent/       HTTPS heartbeat sender and bounded queue
internal/protocol/    versioned heartbeat wire types
internal/secretfile/  0600 token-file reader
internal/procfs/      /proc parsing helpers
internal/strictjson/  strict JSON decoding (duplicate keys/unknown fields rejected)
internal/runbook/     fixed-argv runbook policies, dry-run plans, STOP/idempotency
internal/patchinv/    read-only dpkg/apt patch inventory
internal/stop/        local STOP latch check
docs/PWA_INFRA_CONTRACT.md  read-only PWA infrastructure-state contract
examples/policy.json  example threshold config
testdata/             synthetic /proc and os-release fixtures
```

## Security

See [SECURITY.md](SECURITY.md). Local commands have no listener, outbound transport or command
execution surface. `server` listens only on `-addr` (default loopback), and `agent` requires
HTTPS with certificate verification. `POST /mcp` is read-only and uses the same bearer auth as
GET routes. The audit hash chain is local-only and will need external checkpoint anchoring
before claiming tamper-proof storage. There is still no shell or remote execution surface.

## License

Apache-2.0. See [LICENSE](LICENSE).
