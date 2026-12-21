# Level.io Glossary

Last verified: **2026-12-21**.

| Term | Meaning |
| :--- | :--- |
| **Agent** | Lightweight endpoint daemon (`C:\Program Files\Level\level.exe`, service `Level` / `Level Agent Service` on Windows) initiating outbound HTTPS/WebSocket connections. |
| **Automation** | Trigger-plus-actions workflow executed on matching devices (scheduled, monitor-alert remediation, tag/group event, custom-field change, or webhook). |
| **Blueprint** | Repository term for a declarative JSON specification under `blueprints/` documenting an automation, monitor policy, or custom field schema with manual `ui_setup_steps`. |
| **Custom Field** | Structured metadata attached to **Organization → Group → Device** (cascading override hierarchy). Types: Boolean, Text, Secret (optional **Admin Only** flag). |
| **Group** | Hierarchical container organizing endpoints (typically by client/site/role) for scoping permissions and cascading custom fields. |
| **Monitor Policy** | Collection of threshold/script/service/event checks targeted to devices via **Tags**, opening alerts and optionally triggering remediation automations. |
| **osquery** | Built-in read-only SQL agent interface for fast cross-platform endpoint queries (see [osquery.md](./osquery.md)). |
| **Run Context** | Execution identity for scripts: `Local System` (default elevated background) or `Current User` (interactive desktop session). |
| **System Variable** | Read-only `level_*` variable populated by Level.io (e.g., `{{level_device_hostname}}`, `{{level_time}}`). |
| **Tag** | Flat label applied to devices for dynamic targeting of monitor policies, automations, and Tag-Gate controls (see [script-patterns.md](./script-patterns.md)). |
| **Tag-Gate** | Clean-room opt-in/opt-out pattern (`script-allow` / `script-block` + per-app `:pin`/`:reinstall`/`:remove`/`:install` overrides). |
| **Webhook (Inbound)** | Generated `POST` URL triggering a Level.io automation (`POST /v2/automations/webhooks/{token}`). |
| **Webhook (Outbound)** | Event `POST` sent *from* Level.io (`alert_*`, `device_*`, `group_*`), signed via `X-Level-Signature: sha256=<hex>`. |
