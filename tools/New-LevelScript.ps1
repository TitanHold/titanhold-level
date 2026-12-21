<#
.SYNOPSIS
    Scaffolds a new Level.io Windows PowerShell script and companion .meta.json from templates.
.DESCRIPTION
    Human-accessible equivalent of the level-script-author skill. Creates BOM-free UTF-8
    LF-ended files under scripts/windows/<Category>/<Name>.ps1 and .meta.json.
.PARAMETER Name
    PowerShell Verb-Noun script name (without .ps1), e.g., Get-SampleMetric.
.PARAMETER Category
    Script category directory under scripts/windows/.
.PARAMETER Description
    Concise description (10-500 chars) stored in metadata.
.PARAMETER RunAs
    Execution context (system, current_user, or either).
.PARAMETER TimeoutSeconds
    Expected Level.io timeout in seconds (10..3600, default: 60).
.PARAMETER MutatesSystem
    Set when the script modifies endpoint state.
.PARAMETER DryRun
    Preview target paths without writing files.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[A-Z][A-Za-z0-9]*-[A-Z][A-Za-z0-9]*$')]
    [string]$Name,

    [Parameter(Mandatory = $true)]
    [ValidateSet('diagnostics', 'inventory', 'maintenance', 'remediation', 'security', 'software')]
    [string]$Category,

    [Parameter(Mandatory = $true)]
    [ValidateLength(10, 500)]
    [string]$Description,

    [Parameter(Mandatory = $false)]
    [ValidateSet('system', 'current_user', 'either')]
    [string]$RunAs = 'system',

    [Parameter(Mandatory = $false)]
    [ValidateRange(10, 3600)]
    [int]$TimeoutSeconds = 60,

    [Parameter(Mandatory = $false)]
    [switch]$MutatesSystem,

    [Parameter(Mandatory = $false)]
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    if ($Name -cnotmatch '^[A-Z][A-Za-z0-9]*-[A-Z][A-Za-z0-9]*$') {
        Write-Error -Message "Script Name '$Name' must use strict PascalCase Verb-Noun format (e.g., Get-SampleMetric)." -ErrorAction Continue
        exit 1
    }

    $verb = ($Name -split '-')[0]
    if ($null -eq (Get-Verb -Verb $verb)) {
        Write-Error -Message "Unapproved PowerShell verb '$verb' in '$Name'. Use an approved verb from Get-Verb." -ErrorAction Continue
        exit 1
    }

    $repoRoot = Split-Path -Path $PSScriptRoot -Parent
    $targetDir = Join-Path -Path $repoRoot -ChildPath "scripts\windows\$Category"
    $ps1Path = Join-Path -Path $targetDir -ChildPath "$Name.ps1"
    $metaPath = Join-Path -Path $targetDir -ChildPath "$Name.meta.json"
    $relPs1 = "scripts/windows/$Category/$Name.ps1"
    $slugId = (($Name -creplace '([A-Z]+)([A-Z][a-z])', '$1-$2') -creplace '([a-z0-9])([A-Z])', '$1-$2').ToLowerInvariant()
    $today = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd')

    if ((Test-Path -LiteralPath $ps1Path) -or (Test-Path -LiteralPath $metaPath)) {
        Write-Error "Target script or metadata already exists: $relPs1"
        exit 1
    }

    if ($DryRun) {
        [ordered]@{
            id          = $slugId
            script_path = $ps1Path
            meta_path   = $metaPath
            dry_run     = $true
        } | ConvertTo-Json -Depth 3 -Compress
        exit 0
    }

    if (-not (Test-Path -LiteralPath $targetDir -PathType Container)) {
        $null = New-Item -ItemType Directory -Path $targetDir -Force
    }

    $tplPs1 = [IO.File]::ReadAllText((Join-Path -Path $repoRoot -ChildPath 'scripts\_templates\template.ps1'), [Text.Encoding]::UTF8)
    $metaObj = [ordered]@{
        id                       = $slugId
        name                     = ($Name -replace '-', ' ')
        description              = $Description.Trim()
        version                  = '1.0.0'
        platform                 = 'windows'
        language                 = 'powershell'
        category                 = $Category
        script_path              = $relPs1
        run_as                   = $RunAs
        timeout_seconds          = $TimeoutSeconds
        powershell_versions      = @('5.1', '7+')
        mutates_system           = [bool]$MutatesSystem
        requires_reboot_possible = $false
        output_format            = 'json'
        variables                = @(
            [ordered]@{
                name        = 'TargetValue'
                type        = 'string'
                required    = $false
                default     = 'default-value'
                description = 'Validated alphanumeric example parameter.'
            },
            [ordered]@{
                name        = 'DryRun'
                type        = 'boolean'
                required    = $false
                default     = $false
                description = 'Preview planned actions without modifying the endpoint.'
            }
        )
        exit_codes               = [ordered]@{
            '0' = 'Success'
            '1' = 'Validation error or execution failure'
        }
        tags                     = @($Category, 'windows')
        references               = @('https://level.io/docs')
        last_reviewed            = $today
    }

    $utf8NoBom = New-Object System.Text.UTF8Encoding ($false)
    [IO.File]::WriteAllText($ps1Path, ($tplPs1 -replace "`r`n", "`n"), $utf8NoBom)
    $metaJson = (($metaObj | ConvertTo-Json -Depth 5) -replace "`r`n", "`n") + "`n"
    [IO.File]::WriteAllText($metaPath, $metaJson, $utf8NoBom)

    Write-Output "Created: $relPs1"
    Write-Output "Created: scripts/windows/$Category/$Name.meta.json"
    Write-Output 'Next steps: edit logic/metadata, run tools/build_catalog.py, tools/validate_repo.py, and tools/Test-Repo.ps1.'
    exit 0
}
catch {
    Write-Error "Script scaffolding failed: $($_.Exception.Message)"
    exit 1
}
