# Declarative Blueprints

Level.io policies, automations, and custom field definitions are maintained here as validated JSON specifications conforming to [blueprint.schema.json](../schemas/blueprint.schema.json).

> [!NOTE]
> These files are repository source-of-truth **blueprints**, not raw Level.io console import payloads. Follow each blueprint's `ui_setup_steps` to apply or audit it inside your Level.io workspace.

## Contents

- `automations/service-auto-remediation.json` — Monitor-alert triggered Windows service auto-remediation using `Repair-WindowsService.ps1`.
- `automations/stale-device-tag.json` — Scheduled hygiene automation pattern for flagging stale endpoints via tags/custom fields.
- `monitors/windows-baseline-health.json` — Baseline CPU, memory, disk, and service monitor policy template targeting tagged Windows endpoints.
- `custom-fields/standard-schema.json` — Standard Organization → Group → Device custom field definitions (Boolean, Text, Secret / Admin Only).
