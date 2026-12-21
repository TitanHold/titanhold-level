# TitanHold Level.io RMM Safety Rules

- Keep all `.ps1`, `.psm1`, and `.psd1` files dual-compatible with Windows PowerShell 5.1 and PowerShell 7+ (no PS7-only syntax or .NET Core-only APIs; UTF-8 without BOM, LF endings).
- Exit explicitly (`exit 0` on success, non-zero on failure) and assume scripts run under `LOCAL SYSTEM` unless `.meta.json` specifies `current_user`.
- Treat substituted `{{VariableName}}` values as untrusted strings and validate before passing into commands, paths, or dynamic expressions.
- Support `-WhatIf` or `-DryRun` on mutating scripts wherever practical.
- Never commit `.env`, `LEVEL_API_KEY`, `LEVEL_WEBHOOK_SECRET`, enrollment URLs, live `--key` values, client hostnames, or exported CSVs/JSONs.
- Send the raw API key in `Authorization` (no `Bearer ` prefix) to `https://api.level.io/v2`, and verify outbound webhooks with constant-time HMAC-SHA256 over raw bytes.
