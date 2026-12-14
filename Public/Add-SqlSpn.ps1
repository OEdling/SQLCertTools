function Add-SqlSpn {
    <#
        .SYNOPSIS
        Adds SPNs to Engine service accounts. Takes Get-SqlMissingSpn output or Get-SqlCertSpnReport
        .SpnPlan, from the pipeline or -Plan. Duplicates in the input are removed.
        .DESCRIPTION
        For each SPN, the account is read on a domain controller in its own domain (the same DC the change is
        written to): an SPN already there is AlreadyPresent. Otherwise the SPN is searched forest-wide in the
        global catalog; one registered on another account is skipped as Duplicate, never moved.
        Accounts you can't write (CanWriteSpn = $false) are skipped as NoPermission; Detail holds the
        setspn command for someone who has the rights.
        Output per SPN: Account, Spn, Result (Added/AlreadyPresent/Duplicate/NoPermission/Failed/Skipped), Detail.
        .PARAMETER AsCommand
        Change nothing and don't query AD: output one 'setspn -S <spn> "DOMAIN\account"' line per SPN instead,
        for someone with rights on the account. setspn -S does its own duplicate check.
        .EXAMPLE
        $servers | Get-SqlMissingSpn | Add-SqlSpn -WhatIf
        .EXAMPLE
        $servers | Get-SqlMissingSpn | Add-SqlSpn -AsCommand | Set-Clipboard
        .EXAMPLE
        Add-SqlSpn -Plan $report.SpnPlan
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, ValueFromPipeline)][object[]]$Plan,
        [switch]$AsCommand
    )

    begin {
        $items = New-Object System.Collections.Generic.List[object]
        $keys  = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        $prop  = { param($o, $n) if ($o.PSObject.Properties[$n]) { $o.$n } else { $null } }
    }

    process {
        foreach ($p in $Plan) {
            if ($p -and $keys.Add("$($p.Sid)|$($p.Spn)")) { $items.Add($p) }
        }
    }

    end {
        if (-not $items.Count) { return }

        if ($AsCommand) {
            foreach ($item in $items) {
                $account = & $prop $item 'NtAccount'
                if (-not $account) { $account = $item.Account }
                "setspn -S $($item.Spn) `"$account`""
            }
            return
        }

        $searcher = Get-GcSearcher
        try {
            $searcher.PropertiesToLoad.Clear()
            $null = $searcher.PropertiesToLoad.AddRange([string[]]@('distinguishedName', 'objectSid'))

            foreach ($item in $items) {
                $result = 'Added'; $detail = ''
                $ntAccount = & $prop $item 'NtAccount'
                if (-not $ntAccount) { $ntAccount = $item.Account }

                $entry = $null
                try {
                    # 1. Already on the account? Read on the domain's DC, not the (lagging) global catalog.
                    $entry = Get-AccountEntry -DomainDns $item.DomainDns -DistinguishedName $item.DistinguishedName
                    $entry.RefreshCache([string[]]@('servicePrincipalName'))
                    $current = @($entry.Properties['servicePrincipalName'] | ForEach-Object { [string]$_ })
                    if ($current | Where-Object { [string]::Equals($_, $item.Spn, [System.StringComparison]::OrdinalIgnoreCase) }) {
                        $result = 'AlreadyPresent'
                        Write-SqlLog "$($item.Spn) already on $($item.Account)."
                    }
                    else {
                        # 2. Registered on another account anywhere in the forest?
                        $searcher.Filter = "(servicePrincipalName=$(ConvertTo-LdapFilterValue $item.Spn))"
                        $owners = @()
                        $col = $searcher.FindAll()
                        try {
                            $owners = @($col | ForEach-Object {
                                [pscustomobject]@{
                                    Dn  = [string]$_.Properties['distinguishedname'][0]
                                    Sid = (New-Object System.Security.Principal.SecurityIdentifier([byte[]]$_.Properties['objectsid'][0], 0)).Value
                                }
                            } | Where-Object { $_.Sid -ne $item.Sid })
                        }
                        finally { $col.Dispose() }

                        if ($owners.Count) {
                            $result = 'Duplicate'; $detail = ($owners.Dn -join '; ')
                            Write-SqlLog "$($item.Spn) is registered on $detail - not added to $($item.Account) (duplicate SPN)." 'Error'
                        }
                        elseif ((& $prop $item 'CanWriteSpn') -eq $false) {
                            $result = 'NoPermission'; $detail = "setspn -S $($item.Spn) `"$ntAccount`""
                            Write-SqlLog "No permission to write SPNs on $($item.Account) - not added. For someone with rights: $detail" 'Warning'
                        }
                        elseif ($PSCmdlet.ShouldProcess($item.Account, "Add SPN $($item.Spn)")) {
                            # 3. Add.
                            $null = $entry.Properties['servicePrincipalName'].Add($item.Spn)
                            $entry.CommitChanges()
                            Write-SqlLog "Added $($item.Spn) to $($item.Account)." 'Success'
                        }
                        else { $result = 'Skipped' }
                    }
                }
                catch {
                    # 0x8007200D: the value already exists (added meanwhile) - not an error.
                    if ($_.Exception.HResult -eq -2147016691 -or ($_.Exception.InnerException -and $_.Exception.InnerException.HResult -eq -2147016691)) {
                        $result = 'AlreadyPresent'
                        Write-SqlLog "$($item.Spn) already on $($item.Account)."
                    }
                    else {
                        $result = 'Failed'; $detail = $_.Exception.Message
                        Write-SqlLog "Adding $($item.Spn) to $($item.Account) failed: $detail (no permission? use setspn / Copy SPN commands)" 'Error'
                    }
                }
                finally { if ($entry) { $entry.Dispose() } }

                [pscustomobject]@{ Account = $item.Account; Spn = $item.Spn; Result = $result; Detail = $detail }
            }
        }
        finally { $searcher.Dispose() }
    }
}
