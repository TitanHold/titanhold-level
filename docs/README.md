# Human Operations & Contributor Guides

Every AI agent rule and skill in this repository has a direct human-accessible guide and CLI equivalent:

| Human Guide / Tool | AI Equivalent | Purpose |
| :--- | :--- | :--- |
| [CONTRIBUTING.md](../CONTRIBUTING.md) | [AGENTS.md](../AGENTS.md) | Repo conventions, security hygiene, Git SHA-256 note, CI gates |
| [authoring-scripts.md](./authoring-scripts.md) + [New-LevelScript.ps1](../tools/New-LevelScript.ps1) | [level-script-author](../.agents/skills/level-script-author/SKILL.md) | Create, review, and test endpoint scripts & `.meta.json` |
| [api-and-blueprints.md](./api-and-blueprints.md) + [New-LevelBlueprint.ps1](../tools/New-LevelBlueprint.ps1) + [Update-OpenApiSpec.ps1](../api/schema/Update-OpenApiSpec.ps1) | [level-api-and-blueprints](../.agents/skills/level-api-and-blueprints/SKILL.md) | Work with REST API v2, webhooks, OpenAPI spec, and blueprints |
| [curating-knowledge.md](./curating-knowledge.md) + [build_catalog.py](../tools/build_catalog.py) | [level-knowledge-curator](../.agents/skills/level-knowledge-curator/SKILL.md) | Verify docs, log gotchas, and regenerate the catalog |
| [api/examples/](../api/README.md) (`Export-DeviceInventory`, `Get-OpenAlertsReport`, `Get-StaleDevicesReport`, `Get-PendingUpdatesReport`, `Get-ActivityAuditReport`, `Test-WebhookPayload`) | [api/mcp/README.md](../api/mcp/README.md) | Query Level.io API v2 and test webhooks from PowerShell |

## Browse the Full Inventory

- [CATALOG.md](./CATALOG.md) — Auto-generated searchable index of all scripts, variables, exit codes, blueprints, and `LevelRmm` module functions.
- [knowledge/README.md](../knowledge/README.md) — Verified Level.io reference documentation, osquery patterns, patching, RBAC, troubleshooting, and glossary.
