# Public REST API v2 & Webhooks

Last verified: **2026-12-21**.

## Base URL & Authentication

- **Base URL**: `https://api.level.io/v2`
- **API keys**: Created under **Settings → API keys** (Read-Only or Read-Write permissions).
- **Authorization header**: Pass the **raw API key** directly — **do not** add a `Bearer ` prefix:

```http
Authorization: YOUR_API_KEY
Content-Type: application/json
```

Use the PowerShell module under [`api/LevelRmm/`](../api/LevelRmm/) rather than hand-rolling ad-hoc `Invoke-RestMethod` calls.

## Core Resource Endpoints

Verify exact request/response schemas and optional filter params against [developers.level.io](https://developers.level.io) before writing mutating integrations:

| Resource | Path | Notes |
| :--- | :--- | :--- |
| Devices | `/v2/devices` | Read, update, delete devices |
| Groups | `/v2/groups` | Manage groups and device membership |
| Alerts | `/v2/alerts` | List/read alerts, resolve alerts (e.g. `POST /v2/alerts/{id}/resolve` — **Verify exact path in API docs before production use**) |
| Automations | `/v2/automations` | List workflows, trigger webhooks, inspect runs |
| Tags | `/v2/tags` | CRUD tags, assign/remove via `/v2/tags/devices` |
| Custom Fields | `/v2/custom-fields` | Manage custom field schema definitions |
| Custom Field Values | `/v2/custom-field-values` | Read, update, clear values |
| Updates | `/v2/updates` | Query OS update and patch state |

## Cursor Pagination

List endpoints use cursor-based pagination (not page numbers or offsets):

- `limit` — Integer page size; default `20`, max `100`.
- `starting_after` — Resource ID cursor returning items *after* that ID.
- `ending_before` — Resource ID cursor returning items *before* that ID.

Response envelope:
- `data` — Array of resource objects.
- `has_more` — Boolean indicating whether additional pages exist.

Example:

```http
GET https://api.level.io/v2/devices?limit=100&starting_after=LAST_RECORD_ID
Authorization: YOUR_API_KEY
```

## Rate Limits & Retries

- Handle `429 Too Many Requests` and transient `5xx` responses with exponential backoff (respecting the `Retry-After` header when present).
- Exact per-minute/per-second burst quotas are **not** hard-documented as a single global number — treat rate limiting defensively.

## Outbound Webhooks & Signature Verification

Documented event families:
- `alert_active`, `alert_resolved`
- `device_created`, `device_updated`, `device_deleted`
- `group_created`, `group_updated`, `group_deleted`

### Verifying `X-Level-Signature`

1. Require HTTPS on the receiver endpoint and configure a high-entropy signing secret in Level.io (if omitted, `X-Level-Signature` is not sent).
2. Read the **raw HTTP request body bytes** — do **not** parse and re-serialize JSON first (whitespace/key-order changes break the HMAC).
3. Compute `HMAC-SHA256(secret, rawBody)` and format as lowercase hex with the `sha256=` prefix: `sha256=<hex>`.
4. Compare against the `X-Level-Signature` header using a **constant-time** comparison (`Test-LevelWebhookSignature` in `api/LevelRmm/` implements this in PS 5.1 & 7 compatible .NET).

## Primary Sources

- [Level.io Developer Portal](https://developers.level.io)
