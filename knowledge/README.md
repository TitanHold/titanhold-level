# Level.io Knowledge Base

Last verified against official documentation: **2026-12-21**.

## Topics

- [agent-lifecycle.md](./agent-lifecycle.md) — Windows install paths, silent deployment, Intune/GPO notes, `--check` diagnostics, uninstall/cleanup, required domains, ports, P2P vs relay traffic.
- [scripting-and-variables.md](./scripting-and-variables.md) — Script execution contexts, `{{variable_name}}` substitution, `level_*` system variables, exit codes, `stdout` capture, timeouts, and PowerShell 5.1 vs 7 behavior.
- [script-patterns.md](./script-patterns.md) — Clean-room Tag-Gate policy evaluation, concurrent-run lockfiles, and why to avoid unpinned runtime `iex` loaders.
- [automations-and-monitors.md](./automations-and-monitors.md) — Triggers, conditions, monitor policies, remediation pipelines, alerts, and custom fields hierarchy/types.
- [api-and-webhooks.md](./api-and-webhooks.md) — Complete REST API v2 matrix (21 paths / 36 operations), OpenAPI spec URL, authentication header, cursor pagination, retries, and webhook HMAC-SHA256 verification.
- [public-resources.md](./public-resources.md) — Catalog of publicly accessible Level.io library items, community repos, cross-RMM script libraries, and license notes.
- [gotchas.md](./gotchas.md) — Quick reference of real-world Level.io and Windows RMM pitfalls.

## Maintenance Policy

- Record the verification date and source URL whenever adding or updating a claim.
- Label UI-specific steps or undocumented edge cases with **Verify in tenant** until confirmed against a live Level.io workspace.
- Never store tenant IDs, API keys, webhook secrets, or customer-identifying device data in this folder.
