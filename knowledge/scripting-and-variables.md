# Scripting, Variables & Execution Context

Last verified: **2026-12-21**.

## Supported Languages & Context

- Level.io's script library supports PowerShell, Bash, Zsh, Python, Go, Ansible, and osquery. (This repository currently targets **Windows PowerShell 5.1 & 7** first.)
- **Execution contexts**:
  - **Local System** (default for elevated background operations)
  - **Current User** (interactive context for desktop/user-profile tasks)

## Exit Codes (Success vs Failure)

Level.io determines whether a script action succeeded or failed purely from its exit code:

- `0` → **Success**
- Any non-zero integer (e.g., `1`, `2`) → **Failed**

Always emit an explicit `exit 0` or `exit 1` (or higher) in `try`/`catch` blocks. Unhandled non-terminating errors in PowerShell often leave `$LASTEXITCODE` / process exit code at `0`, causing silent false-green runs.

## Variables & Inline Substitution

- Level.io renders variables using double-curly-brace syntax: `{{variable_name}}`.
- Variables can be inserted manually or via the `{x}` variable picker in the script/automation editor.
- Substitution occurs **before** the script executes on the endpoint.
- **Security invariant**: Treat every substituted `{{variable_name}}` value as untrusted input. If a value contains `'`, `"`, `` ` ``, `$()`, or newlines, direct interpolation into a command string can break syntax or cause command injection. Validate or allowlist inputs before using them.
- **Script output capture**:
  - Under a script action's **Additional options**, **Assign action output to variable** captures full `stdout` into an automation variable for downstream steps.
  - Inline script-variable assignment syntax: `Write-Output "{{script_variable_name=value}}"` on its own line (reported by Level.io docs search results and `coolnetworks/COOLForge`; **Verify in tenant** before relying on it over `Assign action output to variable` or JSON `stdout`).

### Safe `{{VariableName}}` Binding for `param()` Scripts

Because Level.io substitutes `{{VariableName}}` **before** PowerShell parses the script, never place a placeholder directly inside a `param()` default (e.g., `param([string]$ServiceName = '{{service_name}}')` breaks out on any `'`, `"`, or closing parenthesis and allows command injection).

> **Warning — Parse-time `@' ... '@` escape**: A single-quoted PowerShell here-string (`@' ... '@`) is **NOT** a security boundary against untrusted `{{VariableName}}` values. Because substitution occurs before parsing, any payload containing a newline followed by `'@` (for example `\n'@\n<PowerShell code>`) closes the here-string at parse time and executes arbitrary commands as `LOCAL SYSTEM` **before** any post-assignment `-notmatch` check runs.

Required defenses when passing dynamic variables or webhook parameters to endpoint scripts:

1. **Require authenticated callers**: Enable **Require Authorization header** on Level.io automation webhooks so unauthenticated parties cannot inject payloads.
2. **Enforce strict upstream allowlisting or Base64 encoding**: Validate values in the calling automation/service against a strict allowlist (for example, MAC address or IPv4 CIDR) or Base64-encode inputs upstream (standard Base64 `[A-Za-z0-9+/=]` contains no newlines, quotes, or `@`), then strictly validate the decoded value in PowerShell before passing it to commands or paths.
3. **Only use `@' ... '@` as a secondary quoting aid** for trusted, upstream-sanitized values (defense in depth), never as the sole protection for untrusted input:

```powershell
# Defense in depth ONLY: caller must be authenticated AND strictly allowlist
# or Base64-encode {{service_name_b64}} upstream before substitution.
$rawServiceNameB64 = @'
{{service_name_b64}}
'@
$rawServiceNameB64 = $rawServiceNameB64.Trim()
if ($rawServiceNameB64 -notmatch '^[A-Za-z0-9+/=]{1,344}$') {
    Write-Error 'Invalid Base64 service name format.'
    exit 1
}
$rawServiceName = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($rawServiceNameB64))
if ($rawServiceName -notmatch '^[A-Za-z0-9_.\-]{1,256}$') {
    Write-Error 'Invalid decoded service name format.'
    exit 1
}
```

#### `Mandatory` `param()` Script Library UX

Scripts in this repository often declare `[Parameter(Mandatory = $true)]` in `param()` blocks (for example, `Invoke-WakeOnLan.ps1`). When pasting a script directly into the Level.io Script Library for unattended execution, PowerShell will fail or hang waiting for interactive input if a `Mandatory` parameter is omitted. Either pass all required arguments explicitly via a wrapper script (with the upstream authentication and allowlist/Base64 guarantees above), or adapt the Script Library copy to accept non-mandatory runtime-validated variables sourced safely from automation settings.

### Custom Field Reference Prefix (`cf_`)

When referencing custom fields as template variables in Level.io scripts or automations, Level.io uses the `cf_` prefix (for example, a custom field named `last_inventory_utc` is referenced as `{{cf_last_inventory_utc}}`). Verify exact generated variable names via the `{x}` variable picker in the tenant UI.

## Built-in System Variables (`level_*`)

Read-only built-in variables share the `level_` prefix:

| Variable | Type | Description |
| :--- | :--- | :--- |
| `level_time` | Date/Time | Current time (ISO 8601) |
| `level_device_id` | Text | Internal unique device ID |
| `level_device_hostname` | Text | Device hostname |
| `level_device_nickname` | Text | Custom nickname assigned to device |
| `level_device_public_ip_address` | Text | External IP address |
| `level_device_private_ip_addresses` | Text | Comma-separated internal IP addresses |
| `level_device_architecture` | Text | CPU architecture |
| `level_device_cpu_cores` | Number | Number of CPU cores |
| `level_device_memory` | Number | Total memory in raw bytes |
| `level_device_memory_formatted` | Text | Human-readable total memory (e.g., `16 GB`) |
| `level_device_os` | Text | Operating system name |
| `level_device_os_version` | Text | OS version string |
| `level_device_manufacturer` | Text | Reported hardware manufacturer |
| `level_device_model` | Text | Reported hardware model |
| `level_device_last_boot_at` | Date/Time | Last boot timestamp (ISO 8601) |
| `level_device_last_seen_at` | Date/Time | Last seen timestamp (ISO 8601) |
| `level_device_first_seen_at` | Date/Time | First seen timestamp (ISO 8601) |
| `level_group_id` | Text | Group ID (**Verify in tenant** — reported by community docs) |
| `level_group_name` | Text | Group name (**Verify in tenant** — reported by community docs) |
| `level_group_path` | Text | Full group path (**Verify in tenant** — reported by community docs) |
| `level_tag_names` | Text | Comma-separated tag names (**Verify in tenant** — reported by community docs) |
| `level_tag_ids` | Text | Comma-separated tag IDs (**Verify in tenant** — reported by community docs) |

## Timeouts

- Default script/shell action timeout: **100 seconds** (configurable via **Timeout (in seconds)** in the action configuration panel).
- Runs exceeding the timeout are marked as failed. Keep scripts fast and bounded, or raise the timeout explicitly and record the required value in `*.meta.json`.

## Windows PowerShell 5.1 vs PowerShell 7

- `powershell.exe` (5.1, .NET Framework) and `pwsh.exe` (7+, .NET) are separate engines with **separate** ExecutionPolicy registry hives.
- Under `LOCAL SYSTEM`, the `CurrentUser` scope points to the system profile (`systemprofile`), **not** an interactively logged-on administrator.
- Prefer process-scoped bypass only when wrapping external script invocations (`-ExecutionPolicy Bypass -Scope Process -Force`).
- Author scripts so they pass `PSScriptAnalyzer` `PSUseCompatibleSyntax` for both `5.1` and `7.4`.

## Common `LOCAL SYSTEM` Traps on Windows

- **WinGet**: Usually absent from `SYSTEM`'s `PATH`. Resolve `winget.exe` under `C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_*_8wekyb3d8bbwe\winget.exe`.
- **`HKCU:`**: Points to `S-1-5-18`, not the signed-in user's registry hive. Load/target `Registry::HKEY_USERS\<SID>` if modifying per-user settings from `SYSTEM`.
- **Network shares**: Computer account auth applies (`DOMAIN\COMPUTER$`), not user mapped drives (`Z:`).

## Primary Sources

- [Level.io Docs](https://level.io/docs)
