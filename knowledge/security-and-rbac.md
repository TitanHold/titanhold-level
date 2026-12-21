# Security, RBAC & Audit Hygiene

Last verified: **2026-12-21**.

## API Key Least Privilege

- Create dedicated keys under **Settings → API keys** — one key per integration or workflow.
- **Read-Only keys** for reporting, exports, dashboards, and initial AI/MCP testing (`api/mcp/README.md`).
  - **Recovery key exposure warning**: Even a Read-Only API key may still expose plaintext BitLocker/FileVault recovery keys via `GET /v2/devices?include_recovery_keys=true` (**Verify in tenant RBAC**). Strip or block `include_recovery_keys` in any proxy, report, or MCP wrapper exposing device data to untrusted consumers or LLMs.
- **Read-Write keys** only for vetted automations requiring mutations (`POST`/`PATCH`/`DELETE`) or authenticated webhook triggers.
- Store keys in environment variables (`LEVEL_API_KEY`) or a secrets manager; never hardcode them in scripts, `.env` committed to git, or `mcp_config.json`.
- Remember: Level.io API v2 uses `Authorization: <RAW_API_KEY>` (no `Bearer ` prefix).

## Custom Fields & Secret Protection

- Mark sensitive custom fields (API tokens, deployment keys, recovery secrets) as **Secret** and enable **Admin Only** so standard technicians cannot read them.
- Never write secret values or BitLocker recovery passwords to script `stdout` (see [Get-BitLockerRecoveryStatus.ps1](../scripts/windows/security/Get-BitLockerRecoveryStatus.ps1) — checks protector *presence* only).
- Treat every `{{variable}}` placeholder substituted into scripts as untrusted input; validate against explicit patterns or allowlists.

## Audit Trail (`/v2/activities`)

- Use `Get-LevelActivity` (`GET /v2/activities`) or [Get-ActivityAuditReport.ps1](../api/examples/Get-ActivityAuditReport.ps1) to review recent tenant activity filtered by `category`, `source_type`, `involving_id`, `date_from`, and `date_to`.
- Exact role names and granular RBAC permissions in the web console: **Verify in tenant** under Workspace Settings → Users/Roles.

## Script Supply-Chain Security

- Prefer reviewed, standalone scripts stored in Level.io's Script Library over runtime `Invoke-Expression` loaders pulling unpinned code from GitHub (see [script-patterns.md](./script-patterns.md)).
- Audit external repositories' licenses before adapting code (see [public-resources.md](./public-resources.md)).

## Endpoint Security Hygiene

- Protect `level.exe --key <redacted> --action=run` service command lines from being pasted into tickets, logs, or version control.
- Rotate API keys and webhook signing secrets immediately if exposed.

## Primary Sources

- [Level.io Docs](https://level.io/docs)
- [Level.io API Reference](https://levelapi.readme.io/reference/)
