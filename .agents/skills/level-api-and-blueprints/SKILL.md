---
name: level-api-and-blueprints
description: >-
  Use this skill when building Level.io REST API v2 integrations, verifying
  Level.io webhooks, writing reporting scripts under `api/`, or authoring
  declarative automation, monitor, and custom-field blueprints under `blueprints/`.
---

# Level.io API, Webhooks & Blueprints

Follow this procedure for API integrations, webhook handlers, and blueprint changes.

## Steps

1. **Read the verified reference**:
   - Check [api-and-webhooks.md](../../../knowledge/api-and-webhooks.md) and [automations-and-monitors.md](../../../knowledge/automations-and-monitors.md).
   - For endpoint schemas not already documented locally, verify against https://developers.level.io before coding mutating calls.
2. **Use `api/LevelRmm` for PowerShell API calls**:
   - Load credentials from `LEVEL_API_KEY` or a `SecureString` parameter — never hardcode keys or commit `.env`.
   - Remember: Level.io API v2 expects the **raw** API key in `Authorization` (no `Bearer ` prefix).
   - Use `Get-LevelPagedList` for cursor pagination (`limit` ≤ 100, `starting_after`, `has_more`).
   - Never print `Authorization` headers or webhook secrets in logs or exceptions.
   - Write generated CSV/JSON reports into `exports/` (gitignored).
3. **Verify outbound webhooks securely**:
   - Use `Test-LevelWebhookSignature` over the **raw request body bytes** (never re-serialized JSON).
   - Compare `sha256=<lowercase hex>` using constant-time comparison.
4. **Author declarative blueprints**:
   - Place JSON specs under `blueprints/automations/`, `blueprints/monitors/`, or `blueprints/custom-fields/`.
   - Conform strictly to [blueprint.schema.json](../../../schemas/blueprint.schema.json), including clear `ui_setup_steps` so technicians can apply or audit the policy in Level.io's web console.
   - Check for self-triggering loops when combining `Set Custom Field` actions with `Custom Field Changed` triggers.
5. **Validate**:
   - Run `python tools/build_catalog.py` (updates `docs/CATALOG.md` when blueprints or `LevelRmm` exports change)
   - Run `python tools/validate_repo.py`
   - Run `powershell.exe -NoProfile -ExecutionPolicy Bypass -File tools/Test-Repo.ps1`
