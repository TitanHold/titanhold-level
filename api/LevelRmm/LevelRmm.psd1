@{
    RootModule        = 'LevelRmm.psm1'
    ModuleVersion     = '0.1.0'
    GUID              = '9f4d8e21-3c6b-4a1e-8d5c-2b7a0e4f6c11'
    Author            = 'Internal Operations'
    Description       = 'PowerShell 5.1 and 7+ helper module for the Level.io Public REST API v2 and webhook HMAC verification.'
    PowerShellVersion = '5.1'
    FunctionsToExport = @(
        'Connect-LevelApi',
        'Disconnect-LevelApi',
        'Invoke-LevelApiRequest',
        'Get-LevelPagedList',
        'Get-LevelDevice',
        'Get-LevelGroup',
        'Get-LevelAlert',
        'Get-LevelTag',
        'Get-LevelCustomField',
        'Get-LevelAutomation',
        'Resolve-LevelAlert',
        'Test-LevelWebhookSignature'
    )
    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()
}
