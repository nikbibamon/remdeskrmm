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

Current limitations: single-tenant JSON state (not a multi-tenant production store), only
static admin/read token roles (no per-user accounts/SSO), no PostgreSQL/scale benchmark, no
history retention/compaction, and no independent external audit anchor yet. MCP is read-only;
remote remediation and AI-agent mutating actions remain future phases and must add default-deny
policies, explicit approvals, local STOP priority, replay protection and independent audit
checkpoints before being enabled.
