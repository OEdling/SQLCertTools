#Requires -Version 5.1
<#
    SqlCertTools - SQL Server TLS certificate and SPN checks for standalone servers and AG clusters.
    Uses dbatools (Connect-DbaInstance, Invoke-DbaQuery, Set-DbaNetworkCertificate,
    Enable-DbaForceNetworkEncryption, Invoke-DbaAgFailover), WinRM and ADSI.
#>

Set-StrictMode -Version 2.0
$script:ModuleRoot = $PSScriptRoot
$script:SqlUi = $null
$script:SqlDialog = $null
$script:SqlLastLog = $null
$script:ComputerSidCache = @{}   # Resolve-SqlServiceSid: computer account SIDs looked up in the GC
$script:DcCache = @{}        # domain DNS name -> DC used for SPN reads/writes (Get-DomainController)
# DNS name for extra SANs and SSAS aliases: labels of letters, digits, hyphen and underscore (hyphen not first or
# last in a label). Underscore is accepted but outside the host name standard (RFC 952/1123) - flagged as info.
$script:DnsNamePattern = '^(?=.{1,253}$)[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)*$'

Add-Type -AssemblyName System.DirectoryServices

foreach ($folder in 'Private', 'Public') {
    foreach ($file in @(Get-ChildItem -Path (Join-Path $PSScriptRoot $folder) -Filter '*.ps1' | Sort-Object Name)) {
        . $file.FullName
    }
}

Export-ModuleMember -Function @(Get-ChildItem -Path (Join-Path $PSScriptRoot 'Public') -Filter '*.ps1' | ForEach-Object { $_.BaseName })
