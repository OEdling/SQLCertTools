function ConvertTo-SqlCertCommand {
    <#
        .SYNOPSIS
        Renders a certificate plan as a standalone PowerShell script that calls New-SqlCertificate.
        Used by the GUI "Copy PowerShell" button.
        .PARAMETER Report
        A report from Get-SqlCertSpnReport (also from the pipeline). Its CertPlan is used, and its topology
        unless -TopologyType is given.
        .EXAMPLE
        Get-SqlCertState -Name sql01 | Get-SqlCertSpnReport -ExtraSan 'app-sql.contoso.com' |
            ConvertTo-SqlCertCommand -UseInSqlServer -RestartService | Set-Content .\Request-Sql01Cert.ps1
    #>
    [CmdletBinding(DefaultParameterSetName = 'Plan')]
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

        $q = { param($v) "'" + ([string]$v).Replace("'", "''") + "'" }
        $list = { param($items) '@(' + ((@($items) | ForEach-Object { & $q $_ }) -join ', ') + ')' }

        $sb = New-Object System.Text.StringBuilder
        $null = $sb.AppendLine("# SqlCertTools - certificate request for $(@($Plan | ForEach-Object { $_.Hostname }) -join ', ')")
        $null = $sb.AppendLine("# Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm') by $env:USERDOMAIN\$env:USERNAME")
        $null = $sb.AppendLine("# CA: $($Config.Certificate.CertificationAuthority)   Template: $($Config.Certificate.Template)")
        $null = $sb.AppendLine()
        $null = $sb.AppendLine('Import-Module dbatools -ErrorAction Stop')
        $null = $sb.AppendLine("Import-Module $(& $q (Join-Path $script:ModuleRoot 'SqlCertTools.psd1')) -ErrorAction Stop")
        $null = $sb.AppendLine()
        $null = $sb.AppendLine("`$config = Get-SqlCertConfig -Path $(& $q $Config.Path)")
        $null = $sb.AppendLine()
        $null = $sb.AppendLine('$plan = @(')
        $first = $true
        foreach ($p in $Plan) {
            if (-not $first) { $null = $sb.AppendLine() }
            $first = $false
            $null = $sb.AppendLine('    [pscustomobject]@{')
            $null = $sb.AppendLine("        ComputerName = $(& $q $p.ComputerName)")
            $null = $sb.AppendLine("        Hostname     = $(& $q $p.Hostname)")
            $null = $sb.AppendLine("        Fqdn         = $(& $q $p.Fqdn)")
            $null = $sb.AppendLine("        InstanceName = $(& $q $p.InstanceName)")
            $null = $sb.AppendLine("        SqlInstance  = $(& $q $p.SqlInstance)")
            $null = $sb.AppendLine("        Subject      = $(& $q $p.Subject)")
            $null = $sb.AppendLine('        San          = @(')
            foreach ($s in @($p.San)) { $null = $sb.AppendLine("            $(& $q $s)") }
            $null = $sb.AppendLine('        )')
            # Servers the certificate goes to: the server itself, or every node of an FCI.
            $targets = if ($p.PSObject.Properties['Targets'] -and @($p.Targets).Count) { @($p.Targets) } else { @($p) }
            $null = $sb.AppendLine('        Targets      = @(')
            foreach ($t in $targets) {
                $null = $sb.AppendLine("            [pscustomobject]@{ ComputerName = $(& $q $t.ComputerName); Hostname = $(& $q $t.Hostname); Fqdn = $(& $q $t.Fqdn); InstanceName = $(& $q $t.InstanceName); SqlInstance = $(& $q $t.SqlInstance); OldThumbprint = $(& $q $(if ($t.PSObject.Properties['OldThumbprint']) { $t.OldThumbprint })) }")
            }
            $null = $sb.AppendLine('        )')
            $null = $sb.Append('    }')
        }
        $null = $sb.AppendLine()
        $null = $sb.AppendLine(')')
        $null = $sb.AppendLine()

        $params = New-Object System.Collections.Generic.List[string]
        $params.Add('-Plan $plan')
        $params.Add('-Config $config')
        if ($UseInSqlServer) { $params.Add('-UseInSqlServer') }
        if ($RestartService) {
            $params.Add('-RestartService')
            $params.Add("-TopologyType $TopologyType")
        }
        if ($RemoveOldCertificate -and $UseInSqlServer) { $params.Add('-RemoveOldCertificate') }
    $params.Add('-InformationAction Continue')
        $null = $sb.AppendLine("New-SqlCertificate $($params -join ' ')")
        $sb.ToString()
    }
}
