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
| `0.1.x` (v0) | Yes, current prototype |

## Current scope and posture

v0.1 is a local Linux monitoring agent:

- No listening sockets, no outbound network transport, no cloud tunnel.
- No shell execution or remote command execution.
- Reads `/proc` and filesystem statistics for the configured disk path.
- Requires only normal local process privileges; running as root is not required.
- Unavailable metrics stay `null` and are reported in `errors`; they are never treated as zero
  or as a healthy value.

The v0 repository does not yet implement fleet management, remote remediation, or an audit
ledger. Future phases must add node identity, token rotation/revocation, TLS verification,
default-deny policies, local STOP priority, and independent audit checkpoint anchoring before
those surfaces are enabled.
