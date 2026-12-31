# RemDesk PWA — read-only infrastructure state contract (P2)

Status: **contract only** (P2 preparation). No files in the PWA repository or the wB7
`fix/remdesk-pwa-send-20261231` branch are changed by this document. Any PWA change must be
a separate isolated diff agreed with the supervisor and must not touch the wB7 PWA-send
branch.

## 1. Purpose and boundaries

The PWA needs to show infrastructure state from `remdeskrmm` without gaining any mutation,
shell or remote-execution capability. This contract exposes only GET endpoints protected by
the existing bearer token model (`admin` or optional `read` token). It adds **no** POST/PUT/
DELETE endpoints, no STOP toggle, no runbook execution and no new MCP tools. The existing
read-only MCP surface stays at six read-only tools.

Use HTTPS (or a loopback/TLS-terminated reverse proxy), send `Authorization: Bearer <read
token>` from the existing session/token storage, and never put tokens in URLs or logs. Do not
show unknown values as zero.

## 2. Endpoints

| Method & path | Auth | Response schema | Purpose |
|---|---|---|---|
| `GET /healthz` | none | `{"status":"ok","stop_active":bool}` | liveness + local STOP state |
| `GET /api/v1/status` | admin/read | `remdeskrmm/status/v1` | operator summary for a status card |
| `GET /api/v1/nodes` | admin/read | `{"nodes": NodeView[]}` | node list with latest metrics/inventory/patches |
| `GET /api/v1/nodes/{id}` | admin/read | `{"node": NodeView, "alerts": Alert[]}` | node detail |
| `GET /api/v1/nodes/{id}/metrics?limit=N` | admin/read | `{"node_id":"...","count":N,"metrics":[HistoryEntry]}` | recent metric history (1..1000) |
| `GET /api/v1/alerts?status=&node_id=` | admin/read | `{"alerts": Alert[]}` | alerts |
| `GET /api/v1/runbooks` | admin/read | `remdeskrmm/runbooks/v1` | loaded runbook policies + `stop_active` (display only) |
| `GET /api/v1/audit/verify` | admin/read | `remdeskrmm/audit_verify/v1` | local hash-chain verification |
| `POST /mcp` | admin/read | MCP JSON-RPC | unchanged read-only tools (6) |

`GET /healthz` is the only unauthenticated endpoint; it returns no node or patch data.

## 3. `GET /api/v1/status` (`remdeskrmm/status/v1`)

```json
{
  "schema": "remdeskrmm/status/v1",
  "status": "ok",
  "stop_active": false,
  "nodes_total": 2,
  "nodes_online": 1,
  "alerts_firing": 1,
  "runbook_policies": 1,
  "patch_known_nodes": 1,
  "patch_unknown_nodes": 1,
  "patch_updates_total": 3,
  "audit_valid": true,
  "audit_entries": 42,
  "server_time": "2026-12-31T11:00:00Z"
}
```

- `status` is `"ok"` or `"stopped"` (local STOP latch active).
- `patch_known_nodes` counts nodes whose latest patch summary has `status:"ok"`;
  `patch_unknown_nodes` counts missing/unknown summaries. `patch_updates_total` sums only
  known nodes. An unknown node is never counted as zero updates.
- `audit_valid` comes from `auditlog.Verify` on the local `audit.jsonl`; `audit_entries` is
  the verified entry count (0 when verification fails).
- `server_time` is the server clock used for the snapshot; `last_seen`/`status` of nodes is
  evaluated against the server's offline window.

## 4. Patch summary (`latest_patches` on `NodeView`)

Schema `remdeskrmm/patches/v1`:

```json
{
  "schema": "remdeskrmm/patches/v1",
  "collected_at": "2026-12-31T11:00:00Z",
  "status": "ok",
  "manager": "apt",
  "installed_packages": 4,
  "update_count": 1,
  "updates_available": [
    {"package":"nginx","architecture":"amd64","installed_version":"1.18.0-6","available_version":"1.18.0-7"}
  ],
  "errors": []
}
```

- `status:"ok"` means metadata was readable and `update_count == len(updates_available)`;
  `status:"unknown"` means missing/unreadable or unsupported metadata (e.g. RPM/dnf or
  `.lz4` apt lists) and the UI must show “patch inventory unknown”, not “0 updates”.
- `manager` is `apt` for dpkg/apt, otherwise `unknown`.
- `updates_available` is always an array (empty when unknown or no updates).
- Node summary from MCP `rmm_nodes_list` has `patch_status` and `patch_updates` (the latter
  omitted when unknown). `NodeView` (GET node/list and MCP `rmm_node_get`) carries the full
  `latest_patches` object.

## 5. `GET /api/v1/runbooks` (`remdeskrmm/runbooks/v1`)

```json
{
  "schema": "remdeskrmm/runbooks/v1",
  "stop_active": false,
  "runbooks": [
    {"id":"nginx-check","description":"Validate nginx config",
     "argv":["/usr/bin/nginx","-t"],"groups":["web"],"timeout_seconds":30}
  ]
}
```

- Display only. The PWA must not render an execution button: no endpoint executes a runbook.
  `runbook dry-run` is a local CLI operation in `remdeskrmm`; its retention/export is an
  operator action, not a PWA API.
- `stop_active` mirrors the local `<state-dir>/STOP` latch. The PWA shows a STOP badge and
  disables any future action UI; it has no endpoint to create or clear STOP.

## 6. Minimal isolated PWA diff (not applied)

If approved, the PWA change is a separate small read-only panel, not a server change:

1. A client module that calls the existing API base with the session bearer token:
   `GET /api/v1/status` on load/interval, `GET /api/v1/nodes`, `GET /api/v1/nodes/{id}`,
   `GET /api/v1/runbooks`.
2. A status card: `status`/`stop_active` badge, online/total, firing alerts, patch known vs
   unknown counts, audit valid indicator, `server_time`.
3. A node detail view: existing metrics/inventory plus `latest_patches` with explicit
   “unknown” state; link to alerts.
4. A read-only runbook list with `argv`/groups/timeout and an explicit “dry-run is local;
   no execution from PWA” note.
5. Error handling: 401 → re-auth; 5xx/network → cached last state marked stale; never turn
   missing/unknown fields into zeros; no new write calls.

No files from this contract were applied to the PWA repository; this keeps the wB7 PWA send
fix branch untouched.
