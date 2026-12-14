@{
    RootModule           = 'SqlCertTools.psm1'
    ModuleVersion        = '0.3.0'
    GUID                 = 'b2a64726-3f1a-4c33-955d-a86a7b7902af'
    Author               = 'Anton Ödling'
    Description          = 'SQL Server TLS certificate and SPN check/creation for standalone servers and AG clusters, with WPF GUI.'
    PowerShellVersion    = '5.1'
    CompatiblePSEditions = @('Desktop', 'Core')
    FunctionsToExport    = @(
        'Get-SqlCertConfig'
        'Get-SqlTopology'
        'Get-SqlNodeState'
        'Get-SqlAccountSpn'
        'Get-SqlCertState'
        'Get-SqlCertSpnReport'
        'Get-SqlMissingSpn'
        'Add-SqlSpn'
        'Remove-SqlSpn'
        'Remove-SqlCertificate'
        'New-SqlCertificate'
        'ConvertTo-SqlCertCommand'
        'Restart-SqlEngine'
        'Start-SqlCertGui'
    )
    CmdletsToExport      = @()
    VariablesToExport    = @()
    AliasesToExport      = @()
}
