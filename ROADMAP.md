# Roadmap

Phases ship in order. A claim about a feature belongs in the README or on tvijo.com only after
the matching evidence exists in this repository.

## v0.1 — local monitoring agent (done)

- `version`, `inventory`, `metrics`, `check`, `run` commands
- Linux metrics from `/proc` and `statfs`; arbitrary `disk_path`
- JSON threshold policy with versioned schema and strict validation
- Missing metrics are `null` with an `errors` entry, never zero
- `check` exit codes: `0` ok, `1` warn, `2` unknown/error
- `run` emits JSONL events until SIGINT/SIGTERM
- Go standard library only; static Linux amd64/arm64 builds; no network, no shell
- Tests with synthetic `/proc` fixtures, malformed input, missing data, boundary thresholds

## v1 — fleet control plane

- Agent identity per host; registration, rotation, and revocation of tokens
- Outbound HTTPS heartbeat with certificate verification; no inbound ports on the host
- Go control plane storing latest node state and threshold alerts
- Offline/online status with explicit last-seen timestamps
- Bounded local queue when the network is unavailable

Evidence required before advertising any of this: integration tests, a two-node fleet scenario,
and documented token lifecycle.

## v2 — alerts and tvijo.com integration

- tvijo.com dashboard, accounts, and billing (Python + Next.js)
- Notification delivery with delivery receipts
- Operator-facing history and audit export
- Independent anchoring of audit checkpoints; a local hash chain alone is not tamper-proof
  against a host administrator

## v3 — remote remediation and AI-agent control

- Default-deny operation policy, explicit operator approvals, local STOP priority
- Remote execution only through reviewed `remdesk` policy and audit primitives
- AI-agent session monitoring and bounded approvals
- Mobile approvals and PWA surfaces

Evidence required before advertising: threat model, security review, default-deny tests, and
replay/duplicate execution protections.

## Non-goals for v0

- Remote shell or arbitrary command execution
- Listening sockets or cloud tunnel
- Fleet dashboard, billing, push notifications
- Claims of tamper-evident or compliance-certified storage
