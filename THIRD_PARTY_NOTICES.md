# Third-Party Notices

This repository contains code and specifications adapted from or referencing third-party open-source projects and official vendor documentation.

## 1. `chucklesb/level_wake-on-lan` (MIT License)

- **Source**: https://github.com/chucklesb/level_wake-on-lan
- **Used in**:
  - [scripts/windows/remediation/Invoke-WakeOnLan.ps1](./scripts/windows/remediation/Invoke-WakeOnLan.ps1) (adapted and hardened for PowerShell 5.1/7+, strict MAC/CIDR validation, endian-safe broadcast calculation, safe socket disposal, explicit exit codes, and `-DryRun` support)
  - [blueprints/automations/wake-on-lan.json](./blueprints/automations/wake-on-lan.json) (declarative relay automation pattern)

```text
MIT License

Copyright (c) 2025 chucklesb

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## 2. `pbozzay/level-mcp` (MIT License — Evaluated Only, Not Bundled)

- **Source**: https://github.com/pbozzay/level-mcp
- **Referenced in**: [api/mcp/README.md](./api/mcp/README.md)
- **Status**: Security/architecture evaluation notes and local template configuration only; no source code or packages from `pbozzay/level-mcp` are bundled in this repository.

## 3. Level.io Official OpenAPI v2 Specification

- **Local copy**: [api/schema/level-v2-rest-api.json](./api/schema/level-v2-rest-api.json)
- **Refreshed via**: [api/schema/Update-OpenApiSpec.ps1](./api/schema/Update-OpenApiSpec.ps1)
- **Notes**: Vendored reference copy of Level.io's published REST API v2 OpenAPI specification (`Level v2 REST API`, version `v2`) used for offline schema reference and validation. Copyright and terms remain with Level.io.
