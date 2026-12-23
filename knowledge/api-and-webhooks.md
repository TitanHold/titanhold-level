# Public REST API v2 & Webhooks

Last verified against official OpenAPI v2 spec (`https://levelapi.readme.io/openapi/level-v2-rest-api.json`): **2026-12-21**.

## Base URL, Spec & Authentication

- **Base URL**: `https://api.level.io/v2`
- **Official OpenAPI v2 JSON**: `https://levelapi.readme.io/openapi/level-v2-rest-api.json` (`21` paths, `36` operations; not vendored — fetch a local gitignored copy via [api/schema/Update-OpenApiSpec.ps1](../api/schema/Update-OpenApiSpec.ps1)).
- **API keys**: Created under **Settings → API keys** (Read-Only or Read-Write permissions).
- **Authorization header**: Pass the **raw API key** directly — **do not** add a `Bearer ` prefix:

```http
Authorization: YOUR_API_KEY
Content-Type: application/json
```

Use the PowerShell module under [`api/LevelRmm/`](../api/LevelRmm/) rather than hand-rolling ad-hoc `Invoke-RestMethod` calls.

## Complete v2 Endpoint Matrix (21 Paths / 36 Operations)

| Method | Path | Summary | Key Params / Body |
| :--- | :--- | :--- | :--- |
| `GET` | `/v2/activities` | List activities | Query: `category`, `source_type`, `involving_id`, `date_from`, `date_to`, pagination |
| `GET` | `/v2/alerts` | List alerts | Query: `device_id`, `status`, pagination |
| `GET` | `/v2/alerts/{id}` | Show alert | Path: `id` |
| `POST` | `/v2/alerts/{id}/resolve` | Resolve alert | Path: `id` |
| `GET` | `/v2/automation-runs/{id}` | Show automation run | Path: `id`; Query: `include_steps` |
| `GET` | `/v2/automations` | List automations | Pagination |
| `GET` | `/v2/automations/webhooks` | List automation webhooks | Pagination |
| `POST` | `/v2/automations/webhooks/{token}` | Trigger webhook | Path: `token`; Body: `device_ids` |
| `GET` | `/v2/custom-field-values` | List custom field values | Query: `assigned_to_id`, `custom_field_id`, pagination |
| `PATCH` | `/v2/custom-field-values` | Update custom field value | Body: `custom_field_id`, `assigned_to_id`, `value`, `force` |
| `DELETE` | `/v2/custom-field-values` | Delete custom field value | Body: `custom_field_id`, `assigned_to_id`, `force` |
| `GET` | `/v2/custom-fields` | List custom fields | Pagination |
| `POST` | `/v2/custom-fields` | Create custom field | Body: `name`, `admin_only` |
| `GET` | `/v2/custom-fields/{id}` | Show custom field | Path: `id` |
| `PATCH` | `/v2/custom-fields/{id}` | Update custom field | Path: `id`; Body: `name`, `admin_only` |
| `DELETE` | `/v2/custom-fields/{id}` | Delete custom field | Path: `id` |
| `GET` | `/v2/devices` | List devices | Query: `group_id`, `ancestor_group_id`, `tag_id`, `hostname`, `serial_number`, `include_*` flags (`operating_system`, `cpus`, `memory`, `disks`, `recovery_keys`, `network_interfaces`, `motherboard`, `security`), pagination |
| `GET` | `/v2/devices/{id}` | Show device | Path: `id`; Query: same `include_*` flags |
| `PATCH` | `/v2/devices/{id}` | Update device | Path: `id`; Body: `name`, `notes`, `group_id` |
| `DELETE` | `/v2/devices/{id}` | Delete device | Path: `id` |
| `GET` | `/v2/groups` | List groups | Query: `parent_id`, pagination |
| `POST` | `/v2/groups` | Create group | Body: `name`, `parent_id` |
| `GET` | `/v2/groups/{id}` | Show group | Path: `id` |
| `PATCH` | `/v2/groups/{id}` | Update group | Path: `id`; Body: `name`, `parent_id` |
| `DELETE` | `/v2/groups/{id}` | Delete group | Path: `id` |
| `POST` | `/v2/groups/{id}/devices` | Assign devices to group | Path: `id`; Body: `device_ids` |
| `DELETE` | `/v2/groups/{id}/devices` | Remove devices from group | Path: `id`; Body: `device_ids` |
| `GET` | `/v2/tags` | List tags | Query: `device_id`, pagination |
| `POST` | `/v2/tags` | Create tag | Body: `name` |
| `GET` | `/v2/tags/{id}` | Show tag | Path: `id` |
| `PATCH` | `/v2/tags/{id}` | Update tag | Path: `id`; Body: `name` |
| `DELETE` | `/v2/tags/{id}` | Delete tag | Path: `id` |
| `POST` | `/v2/tags/{id}/devices` | Tag devices | Path: `id`; Body: `device_ids` |
| `DELETE` | `/v2/tags/{id}/devices` | Remove tag from devices | Path: `id`; Body: `device_ids` |
| `GET` | `/v2/updates` | List updates | Query: `device_id`, `status`, `category`, pagination |
| `GET` | `/v2/updates/{id}` | Show update | Path: `id` |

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

- [Level.io API Reference](https://levelapi.readme.io/reference/)
- [Level.io OpenAPI v2 Spec](https://levelapi.readme.io/openapi/level-v2-rest-api.json)
- [Level.io Developer Portal](https://developers.level.io)
