function Get-SqlMissingSpn {
    <#
        .SYNOPSIS
        Reports missing SPNs (distinct) for SQL Servers, cluster names or AG listeners.
        .DESCRIPTION
        Input: names via -ServerName, or from the pipeline as strings or objects with a ServerName property.
        A name that belongs to a cluster/AG already checked through another input (node, cluster name or
        listener) is skipped, so a list with every member of a cluster checks that cluster once.
        Input is collected first so the console progress bar can show a total; checking starts when the
        input is complete.
        Output: one object per missing SPN, distinct per account and SPN - pipe it to Add-SqlSpn.
        Warnings: servers that could not be checked, report warnings, and Blocked/Error SPN rows.
        .PARAMETER ExtraSan
        Extra SANs, as in the GUI: each adds <san> and <san>:<Port> to the expected SPNs.
        .PARAMETER SsasAlias
        DNS aliases for SSAS, as in the GUI: MSOLAPSvc.3 (and MSOLAPDisco.3 for named instances) SPNs for each.
        SSAS SPNs are checked on every server where an SSAS service is found, alias or not.
        .EXAMPLE
        $servers | Get-SqlMissingSpn | Format-Table ServerName, Account, Spn, Source, CanWriteSpn
        .EXAMPLE
        Import-Csv .\servers.csv | Get-SqlMissingSpn | Add-SqlSpn -WhatIf
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [string[]]$ServerName,
        [string[]]$ExtraSan = @(),
        [string[]]$SsasAlias = @(),
        [hashtable]$Config = (Get-SqlCertConfig)
    )

    begin {
        $names   = New-Object System.Collections.Generic.List[string]
        $covered = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        $emitted = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    }

    process {
        foreach ($n in $ServerName) {
            if ($n -and $n.Trim()) { $names.Add($n.Trim()) }
        }
    }

    end {
        $activity = 'Checking SQL Servers for missing SPNs'
        $total    = $names.Count
        $checked  = 0
        $skipped  = 0
        $missing  = 0

        try {
            for ($i = 0; $i -lt $total; $i++) {
                $name = $names[$i]
                $progress = @{
                    Id              = 1
                    Activity        = $activity
                    Status          = "$($i + 1) of $total - checked $checked, skipped $skipped, missing SPNs $missing"
                    CurrentOperation = $name
                    PercentComplete = [int](100 * $i / [Math]::Max($total, 1))
                }
                Write-Progress @progress

                # Exact names only (short or FQDN as checked); sql01.domainB is not covered by sql01.domainA.
                if ($covered.Contains($name)) {
                    Write-Verbose "${name}: already covered by an earlier check."
                    $skipped++
                    continue
                }

                try {
                    $state = Get-SqlCertState -Name $name -Config $Config
                }
                catch {
                    Write-Warning "${name}: $($_.Exception.Message)"
                    $checked++
                    continue
                }
                $checked++

                # Every name of this server/cluster, short and FQDN, so other inputs for it are skipped.
                $topo = $state.Topology
                $dom  = $state.DnsDomain
                $known = @($name) +
                         @($state.Nodes | ForEach-Object { $_.ComputerName; $_.Hostname; $_.Fqdn }) +
                         @($topo.ClusterName) +
                         @($topo.Listeners | ForEach-Object { $_.ListenerName })
                foreach ($k in $known) {
                    if (-not $k) { continue }
                    $null = $covered.Add($k)
                    if ($dom -and $k -notlike '*.*') { $null = $covered.Add("$k.$dom") }
                }

                $report = Get-SqlCertSpnReport -State $state -ExtraSan $ExtraSan -SsasAlias $SsasAlias -Config $Config
                foreach ($w in $report.Warnings) { Write-Warning "${name}: $w" }
                foreach ($r in @($report.SpnRows | Where-Object { $_.Status -in 'Blocked', 'Error' })) {
                    Write-Warning "${name}: $($r.Spn) $($r.Status) - $($r.Detail)"
                }

                foreach ($p in $report.SpnPlan) {
                    if (-not $emitted.Add("$($p.Sid)|$($p.Spn)")) { continue }
                    $missing++
                    [pscustomobject]@{
                        ServerName        = $name
                        Topology          = $topo.Type
                        Account           = $p.Account
                        Spn               = $p.Spn
                        Source            = $p.Source
                        CanWriteSpn       = $p.CanWriteSpn
                        NtAccount         = $p.NtAccount
                        Sid               = $p.Sid
                        DistinguishedName = $p.DistinguishedName
                        DomainDns         = $p.DomainDns
                    }
                }
            }
        }
        finally {
            Write-Progress -Id 1 -Activity $activity -Completed
        }
        Write-Verbose "Done: $total names, $checked checked, $skipped skipped (covered by a cluster check), $missing missing SPNs."
    }
}
