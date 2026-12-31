# Security Policy

## Reporting a vulnerability

Report vulnerabilities privately through GitHub Security Advisories:

1. Open the repository on GitHub.
2. Go to **Security** → **Report a vulnerability**.

Do not open a public issue for a suspected vulnerability.

Please include the affected version/commit, reproduction steps, and the expected impact.

## Supported versions

| Version | Supported |
|---|---|
| `0.2.x` (observation prototype) | Yes, current branch |
| `0.1.x` (v0) | Local monitoring commands only |

## Current scope and posture

The observation prototype contains:

- Local commands (`version`, `inventory`, `metrics`, `check`, `run`): no listening socket,
  no outbound network transport, no shell execution, reads `/proc` (including `/proc/*/comm`,
  `/proc/net/tcp`, `/proc/net/tcp6`) and `statfs`.
- `server`: single-tenant control-plane API; default listen address is `127.0.0.1:8091`.
  Native TLS is enabled with `-tls-cert`/`-tls-key`; otherwise put it behind a TLS reverse
  proxy. Admin, optional read-only (`-read-token-file`) and node tokens are read from files
  that must be `0600` (no group/other bits). The read token must differ from admin and can only
  call GET routes and the read-only MCP endpoint. Node tokens are stored only as SHA-256
  hashes; plaintext is returned once on create/rotate.
- `POST /mcp`: read-only MCP JSON-RPC endpoint (protocol 2024-11-05) exposing fleet list,
  node detail, alerts, metric history, audit list and audit verify tools. No write, shell or
  remote-execution tool exists. Responses are JSON, not SSE.
- `agent`: requires an `https://` control-plane URL and verifies certificates (optional
  `-ca-file` for a private CA; no insecure-skip switch). On failure it stores heartbeats in a
  bounded local queue (default 100, oldest dropped).
- Server evaluates threshold and required-process/port checks on heartbeat; `unknown` and
  missing required processes/ports are alerts/warnings, never healthy.
- The audit log is a local SHA-256 hash chain (`audit.jsonl`, fsynced per entry); the server
  refuses to extend a broken chain and `/api/v1/audit/verify` / `audit verify` detect edits or
  reordering. This is not tamper-proof against a host administrator who rewrites the entire
  file; external checkpoint anchoring is still required.
- No shell execution, no remote command execution, no file manager or remote desktop.
- P2 read-only preparation: `runbook validate`/`dry-run` validates fixed-argv policies and
  emits deterministic plans only (`executed:false`, no `os/exec` or remote call); the local
  STOP file (`<state-dir>/STOP` or `--stop-file`) blocks all planned nodes and is exposed
  read-only in `/healthz`, `/api/v1/status`, `/api/v1/runbooks` with no remote toggle.
- `patches` and the optional agent patch collector read local dpkg/apt metadata files only
  (no shell/network/writes). Missing/unreadable/unsupported metadata (including RPM/dnf and
  `.lz4` lists) is `status:"unknown"` and never zero. `/api/v1/status` reports known vs
  unknown patch nodes separately.
- `GET /api/v1/status` and `GET /api/v1/runbooks` require the existing admin/read bearer
  token; `POST /mcp` stays read-only with the same six tools. No admin expansion, no new
  mutation endpoints, no public control plane.
- The PWA integration is a contract document only (`docs/PWA_INFRA_CONTRACT.md`); no PWA
  repository or wB7 branch files were changed.

Current limitations: single-tenant JSON state (not a multi-tenant production store), only
static admin/read token roles (no per-user accounts/SSO), no PostgreSQL/scale benchmark, no
history retention/compaction, and no independent external audit anchor yet. Patch visibility
supports apt/dpkg metadata only; RPM/dnf remains `unknown`. Runbook execution/remote
remediation and AI-agent mutating actions remain future phases and must add default-deny
policies, explicit approvals, local STOP priority, replay protection and independent audit
checkpoints before being enabled.
