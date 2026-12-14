function Get-SqlAccountSpn {
    <#
        .SYNOPSIS
        Looks up an AD account by SID and returns its SPNs, its DOMAIN\name (for setspn) and whether the
        current user may write servicePrincipalName on it.
        .DESCRIPTION
        The global catalog finds the account anywhere in the forest. SPNs and permissions are then read from
        a domain controller in the account's domain - the same DC Add-/Remove-SqlSpn write to - so a Check
        right after a change sees it (the global catalog can lag behind by minutes).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Sid)

    $searcher = Get-GcSearcher
    try {
        $searcher.Filter = "(objectSid=$Sid)"
        $searcher.PropertiesToLoad.Clear()
        $null = $searcher.PropertiesToLoad.AddRange([string[]]@('distinguishedName', 'sAMAccountName', 'servicePrincipalName'))
        $res = $searcher.FindOne()
        if (-not $res) { throw "No AD object with SID $Sid in the global catalog." }
        $dn  = [string]$res.Properties['distinguishedname'][0]
        $sam = [string]$res.Properties['samaccountname'][0]
        $gcSpn = @($res.Properties['serviceprincipalname'] | ForEach-Object { [string]$_ })
    }
    finally { $searcher.Dispose() }

    $domain = ((($dn -split ',') | Where-Object { $_ -like 'DC=*' } | ForEach-Object { $_.Substring(3) }) -join '.').ToLowerInvariant()

    $ntAccount = $sam
    try { $ntAccount = (New-Object System.Security.Principal.SecurityIdentifier($Sid)).Translate([System.Security.Principal.NTAccount]).Value } catch { }

    # SPNs and allowedAttributesEffective (attributes the caller can write) from the account's own domain.
    # If the DC can't be reached, fall back to the global catalog's SPNs; permission is then unknown ($null).
    $spn = $gcSpn
    $canWrite = $null
    $dcName = $null
    try {
        $dcName = Get-DomainController -DomainDns $domain
        $entry = Get-AccountEntry -DomainDns $domain -DistinguishedName $dn
        try {
            $entry.RefreshCache([string[]]@('servicePrincipalName', 'allowedAttributesEffective'))
            $spn = @($entry.Properties['servicePrincipalName'] | ForEach-Object { [string]$_ })
            $canWrite = @($entry.Properties['allowedAttributesEffective'] | ForEach-Object { [string]$_ }) -contains 'servicePrincipalName'
        }
        finally { $entry.Dispose() }
    }
    catch {
        Write-SqlLog "${ntAccount}: could not read from a domain controller in $domain ($($_.Exception.Message)) - using the global catalog." 'Warning'
    }

    [pscustomobject]@{
        Sid               = $Sid
        SamAccountName    = $sam
        NtAccount         = $ntAccount
        DistinguishedName = $dn
        DomainDns         = $domain
        DomainController  = $dcName
        Spn               = $spn
        CanWriteSpn       = $canWrite
        Error             = $null
    }
}
