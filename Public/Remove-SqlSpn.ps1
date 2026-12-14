function Remove-SqlSpn {
    <#
        .SYNOPSIS
        Removes SPNs from Engine service accounts. Takes SPN grid rows (Get-SqlCertSpnReport .SpnRows)
        or any objects with Spn, DistinguishedName, DomainDns and optionally NtAccount/Account and CanWriteSpn.
        Changes are written on the domain's DC that Check and Add-SqlSpn read from.
        .EXAMPLE
        $report.SpnRows | Where-Object Status -eq 'Not expected' | Remove-SqlSpn -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory, ValueFromPipeline)][object[]]$Item)

    begin {
        $prop = { param($o, $n) if ($o.PSObject.Properties[$n]) { $o.$n } else { $null } }
    }

    process {
        foreach ($i in $Item) {
            $account = & $prop $i 'NtAccount'
            if (-not $account) { $account = & $prop $i 'Account' }
            $dn      = & $prop $i 'DistinguishedName'
            $domain  = & $prop $i 'DomainDns'
            $result = 'Removed'; $detail = ''

            if (-not $dn -or -not $domain) {
                $result = 'Skipped'; $detail = 'Account not resolved'
                Write-SqlLog "$($i.Spn): account not resolved - not removed." 'Warning'
            }
            elseif ((& $prop $i 'CanWriteSpn') -eq $false) {
                $result = 'NoPermission'; $detail = "setspn -D $($i.Spn) `"$account`""
                Write-SqlLog "No permission to write SPNs on $account - $($i.Spn) not removed. For someone with rights: $detail" 'Warning'
            }
            elseif ($PSCmdlet.ShouldProcess($account, "Remove SPN $($i.Spn)")) {
                $entry = $null
                try {
                    $entry = Get-AccountEntry -DomainDns $domain -DistinguishedName $dn
                    $entry.RefreshCache([string[]]@('servicePrincipalName'))
                    $values = $entry.Properties['servicePrincipalName']
                    $match = @($values | Where-Object { [string]::Equals([string]$_, $i.Spn, [System.StringComparison]::OrdinalIgnoreCase) })
                    if (-not $match.Count) {
                        $result = 'NotPresent'
                        Write-SqlLog "$($i.Spn) is not on $account."
                    }
                    else {
                        foreach ($m in $match) { $values.Remove($m) }
                        $entry.CommitChanges()
                        Write-SqlLog "Removed $($i.Spn) from $account." 'Success'
                    }
                }
                catch {
                    $result = 'Failed'; $detail = $_.Exception.Message
                    Write-SqlLog "Removing $($i.Spn) from $account failed: $detail (no permission? use Copy SPN commands)" 'Error'
                }
                finally { if ($entry) { $entry.Dispose() } }
            }
            else { $result = 'Skipped' }

            [pscustomobject]@{ Account = $account; Spn = $i.Spn; Result = $result; Detail = $detail }
        }
    }
}
