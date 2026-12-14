function New-SqlCertificate {
    <#
        .SYNOPSIS
        Requests, imports and configures a TLS certificate per entry in Get-SqlCertSpnReport .CertPlan.
        .DESCRIPTION
        Key is generated in CurrentUser on this machine, moved as an AES256-encrypted PFX over WinRM to
        LocalMachine\My on the target server(s), and every local/remote artefact is removed afterwards.
        An FCI plan entry has one certificate for all nodes (Targets). No elevation needed unless this
        machine is one of the targets. Old certificates on the servers are left in place.
        .PARAMETER UseInSqlServer
        Configure the new certificate in SQL Server and enable force encryption. Without it the certificate
        is only imported and the Engine's virtual account gets read on its key; SQL Server keeps its
        current certificate (and nothing is restarted).
        .PARAMETER Report
        A report from Get-SqlCertSpnReport (also from the pipeline). Its CertPlan is used, and its topology
        unless -TopologyType is given.
        .PARAMETER RemoveOldCertificate
        After the new certificate is configured, remove the certificate SQL Server was configured with before
        (thumbprint from the check, OldThumbprint on each target) from LocalMachine\My, with its key.
        With -RestartService (not FCI): after the restart, once the error log shows SQL Server loaded the new
        certificate; kept if it didn't. Without a restart, or on an FCI: right away - the running instance
        keeps what it loaded at startup and uses the new certificate from the next start, with no old one to
        fall back to. Never removed while any SQL instance on the server is configured with it.
        Needs -UseInSqlServer.
        .PARAMETER TopologyType
        Decides how -RestartService restarts: Standalone, AvailabilityGroup/AG (rolling, planned failovers)
        or FCI (not restarted).
    #>
    [CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'Plan')]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Plan')][object[]]$Plan,
        [Parameter(Mandatory, ParameterSetName = 'Report', ValueFromPipeline)][object]$Report,
        [hashtable]$Config = (Get-SqlCertConfig),
        [switch]$UseInSqlServer,
        [switch]$RestartService,
        [switch]$RemoveOldCertificate,
        [ValidateSet('Standalone', 'AvailabilityGroup', 'AG', 'FCI')][string]$TopologyType = 'Standalone'
    )

    begin { Assert-SqlCertRequestConfig -Config $Config }

    process {
        # -Report (or a report from the pipeline): plan and topology come from it. An explicit
        # -TopologyType still wins.
        if ($PSCmdlet.ParameterSetName -eq 'Report') {
            if (-not $Report.CertReady) {
                throw "No certificate can be requested from the report for $($Report.State.Topology.ConnectedTo) (CertReady is false) - see its Warnings."
            }
            $Plan = @($Report.CertPlan)
            if (-not $PSBoundParameters.ContainsKey('TopologyType')) { $TopologyType = [string]$Report.State.Topology.Type }
        }

        if ($TopologyType -eq 'AG') { $TopologyType = 'AvailabilityGroup' }

        $results = @(foreach ($node in $Plan) {
            if ($PSCmdlet.ShouldProcess($node.Hostname, "Request and install certificate CN=$($node.Subject)")) {
                Install-SqlNodeCertificate -Node $node -Config $Config -UseInSqlServer ([bool]$UseInSqlServer)
            }
        })

        $done = @($Plan | Where-Object { $h = $_.Hostname; @($results | Where-Object { $_.Configured -and $_.Server -eq $h }).Count })
        if ($done.Count) {
            try {
                if ($RestartService) {
                    Restart-SqlEngine -Server $done -TopologyType $TopologyType -Config $Config -Confirm:$false
                }
                else {
                    foreach ($n in $done) { Write-SqlLog "$($n.Hostname): restart the Engine service on $($n.Hostname) for the new certificate to take effect." 'Warning' }
                }
            }
            finally {
                # Also after a failed (rolling) restart: servers that did restart can still have their old
                # certificate removed - the loaded-certificate check decides per server.
                if ($RemoveOldCertificate) { Remove-SqlOldCertificate -Plan $done -Result $results -TopologyType $TopologyType -Restarted ([bool]$RestartService) }
            }
        }
        elseif ($RestartService -and -not $UseInSqlServer) {
            Write-SqlLog 'No restart: the SQL Server certificate was not changed (-UseInSqlServer not set).'
        }
        $results
    }
}
