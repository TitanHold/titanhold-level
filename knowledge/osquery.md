# osquery in Level.io

Last verified: **2026-12-21**.

Level.io includes native **osquery** support for fast, read-only, cross-platform SQL endpoint queries inside scripts, monitors, and automations.

## Common Windows Tables

| Use Case | Table(s) | Example Focus |
| :--- | :--- | :--- |
| System uptime | `uptime` | `total_seconds`, `days` |
| OS & hardware | `os_version`, `system_info` | Build, hostname, CPU, RAM, manufacturer, model |
| Network / MAC lookup | `interface_addresses`, `interface_details` | IPv4 addresses, MAC address (`wake-on-lan.json` uses this!) |
| Installed software | `programs` | Name, version, publisher, install date |
| Local users & admins | `users`, `groups`, `user_groups` | Enabled accounts, admin group membership |
| Services & startup | `services`, `startup_items` | Running state, start type, persistence entries |
| Open listening ports | `listening_ports` | Port, protocol, PID, address |
| Disk encryption | `bitlocker_info` | Mount point, protection status, encryption % |

Verify exact table availability on the bundled osquery version inside your tenant (**Verify in tenant** via Level.io's script runner or `SELECT version FROM osquery_info;`).

## Ready-to-Use Queries

### Uptime in Days
```sql
SELECT days, hours, minutes, total_seconds FROM uptime;
```

### Primary IPv4 MAC Address (Subnet-Scoped)
Used by [wake-on-lan.json](../blueprints/automations/wake-on-lan.json) (MIT, `chucklesb/level_wake-on-lan`):
```sql
SELECT id.mac
FROM interface_addresses AS ia
JOIN interface_details AS id
  ON ia.interface = id.interface
WHERE ia.address LIKE '%.%.%.%' AND ia.address NOT LIKE '%:%'
  AND in_cidr_block('{{cf_wake_on_lan_subnet}}', ia.address)
ORDER BY id.metric ASC
LIMIT 1;
```

### Listening TCP Ports (Non-Loopback)
```sql
SELECT lp.port, lp.address, lp.protocol, p.name, p.path
FROM listening_ports AS lp
LEFT JOIN processes AS p ON lp.pid = p.pid
WHERE lp.protocol = 6 AND lp.address NOT IN ('127.0.0.1', '::1');
```

## Notes & Gotchas

- osquery is **read-only** by design; pair alerts with PowerShell scripts for remediation.
- Always validate any `{{variable}}` interpolated into SQL strings — untrusted text can break SQL quoting.
- Prefer osquery over PowerShell for high-frequency lightweight inventory checks when available across Windows, macOS, and Linux.

## Primary Sources

- [osquery Schema](https://osquery.io/schema/)
- [Level.io Docs](https://level.io/docs)
