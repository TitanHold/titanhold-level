# Agent Lifecycle & Network Requirements (Windows)

Last verified: **2026-12-21**.

## Core Paths & Service

- **Default install directory**: `C:\Program Files\Level\`
- **Core executable**: `C:\Program Files\Level\level.exe`
- **Windows service** (verified on Windows 11 host, 2026-12-21):
  - Service name: `Level`
  - Display name: `Level Agent Service`
  - Start mode / logon account: `Auto` / `LocalSystem`
  - Command-line pattern: `"C:\Program Files\Level\level.exe" --key <redacted> --action=run` (never commit a live agent key)
- Registry keys and local log file locations: **Verify in tenant** on a live Windows endpoint via `level.exe --check`.

## Deployment

- Generate the account-specific deployment command in the Level.io console under **Add new device → Windows**.
- **PowerShell one-liner**: Run in an elevated PowerShell session (or as `LOCAL SYSTEM` via RMM/Intune). Never commit your tenant's live enrollment URL/command into this repository.
- **Intune**: Save the generated PowerShell installer script as a `.ps1` and deploy via **Devices → Windows → Scripts → Platform Scripts** configured to run as `SYSTEM`.
- **Silent install**: Use the console's silent install option (suppresses UI prompts).
- **Re-installing over a broken install**: Level documents a `?forceInstall=true` URL option (`https://app.level.io/devices?forceInstall=true`) or running the deep cleanup routine below before redeploying.

## Local Diagnostics

Run in an elevated PowerShell prompt:

```powershell
& 'C:\Program Files\Level\level.exe' --check
```

Checks agent registration state, execution context, watchdog status, and HTTPS/WebSocket connectivity to Level backend endpoints (including `online.level.io` and `agents.level.io`).

macOS / Linux equivalent (for future reference): `sudo /usr/local/bin/level --check`.

## Uninstall & Deep Cleanup

Standard uninstall (elevated PowerShell):

```powershell
& 'C:\Program Files\Level\level.exe' --action uninstall
```

Deep cleanup if files or processes linger:

```powershell
#Requires -RunAsAdministrator
& 'C:\Program Files\Level\level.exe' --action uninstall
Get-Process level -ErrorAction SilentlyContinue | Wait-Process -Name Level -Timeout 20
Remove-Item 'C:\Program Files\Level' -Recurse -Force
```

## Network & Firewall Requirements

- **Inbound ports**: None required (all agent connections are outbound-initiated).
- **Outbound port**: TCP **443** (HTTPS / WebSockets).
- **Known required domains**:
  - `online.level.io` — connectivity/reachability checks
  - `agents.level.io` — primary agent communication & backend API
  - `downloads.level.io` — installer and update downloads
  - Check `level.exe --check` output and current Level.io firewall docs if strict allowlisting or TLS inspection proxies are deployed (**Verify in tenant** for any additional regional/relay domains).
- **Remote control & background management**: Uses end-to-end encrypted P2P connections when firewalls/NAT allow, falling back automatically to an encrypted Level relay server.

## Primary Sources

- [Level.io Docs](https://level.io/docs)
- [Level.io Developer Portal](https://developers.level.io)
