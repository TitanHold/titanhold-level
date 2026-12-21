# Evaluating `pbozzay/level-mcp` for Antigravity

Evaluation date: **2026-12-21** (deferred until live `LEVEL_API_KEY` testing begins).

- **Repository**: `https://github.com/pbozzay/level-mcp` (`MIT`, v`0.1.0`)
- **Runtime**: Node.js `>=20`, stdio MCP transport (`@modelcontextprotocol/sdk@1.29.0`, `ajv@8.20.0`)
- **Scope**: Dynamically generates **35 typed MCP tools** from Level.io's OpenAPI v2 specification (`level-v2-rest-api.json`).

## Code & Security Review Findings

Strengths:
- Sends the raw `LEVEL_API_KEY` in the `Authorization` header (no `Bearer ` prefix), matching Level.io API v2.
- Validates tool inputs via `ajv`, URL-encodes path parameters, enforces request timeouts (`AbortSignal.timeout`), and has no third-party telemetry.
- Clean MIT license and minimal dependency surface.

Important caveats before enabling:
1. **`LEVEL_API_BASE_URL` difference (critical)**: `level-mcp` expects `https://api.level.io` (**without** `/v2`) because OpenAPI paths already start with `/v2/...`. Passing `https://api.level.io/v2` (used by `api/LevelRmm`) will double `/v2/v2/...` and fail.
2. **All 35 tools are exposed with no built-in read-only guard**: Destructive operations (`DELETE /v2/devices/{id}`, `DELETE /v2/custom-fields/{id}`, `DELETE /v2/groups/{id}`, `POST /v2/automations/webhooks/{token}`) are callable if given a Read-Write API key.
   - **Mitigation**: Start with a **Read-Only Level.io API key**. If enabling writes later, consider a small fork adding an explicit `LEVEL_MCP_READ_ONLY=true` / tool allowlist guard.
   - **Recovery key exposure warning**: Even a **Read-Only** Level.io API key may still expose plaintext BitLocker/FileVault recovery keys via `GET /v2/devices?include_recovery_keys=true` (**Verify in tenant RBAC**). Strip or block the `include_recovery_keys` parameter in any local MCP wrapper before connecting it to an LLM.
3. **Local runtime prerequisite**: Check `gh api advisories` for `@modelcontextprotocol/sdk` and `ajv` before pinning/installing. On Windows hosts without `node`/`npm` on `PATH`, run via `bun x` or install Node.js 20+ LTS first.
4. **Never commit API keys** in `mcp_config.json` tracked by git.

## Reference Antigravity Configuration (Template)

When ready to test with a **Read-Only** key in your local user config (`~/.gemini/config/mcp_config.json`, never in this repo):

```json
{
  "mcpServers": {
    "level-io-readonly": {
      "command": "node",
      "args": ["<absolute-path-to-reviewed-clone>/dist/index.js"],
      "env": {
        "LEVEL_API_KEY": "${LEVEL_API_KEY}",
        "LEVEL_API_BASE_URL": "https://api.level.io",
        "LEVEL_API_TIMEOUT_MS": "30000"
      }
    }
  }
}
```
