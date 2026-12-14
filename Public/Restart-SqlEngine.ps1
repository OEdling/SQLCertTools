function Restart-SqlEngine {
    <#
        .SYNOPSIS
        Restarts the SQL Server Engine service on the given servers (plan objects from
        Get-SqlCertSpnReport .CertPlan, or anything with Hostname, ComputerName, InstanceName, SqlInstance).
        .DESCRIPTION
        Every step is logged with the server it concerns, how long it took and what was checked.
        Standalone: per server - restart the Engine service (dependent services such as Agent are restarted
          too), wait until SQL Server answers, report the certificate it loaded at startup.
        AvailabilityGroup (alias AG): rolling restart, one server at a time, servers with fewest primaries first.
          Before starting, the AG health of every server is logged. Then per server:
          1. Check roles. For every AG where the server is primary: require a synchronous-commit, connected
             secondary that has all the primary's databases, all SYNCHRONIZED. Checked for all AGs before any
             failover. Never forced. Replicas already restarted are preferred as targets.
          2. Planned failover (Invoke-DbaAgFailover, no -Force) of those AGs; wait until online as PRIMARY.
          3. Count the local AG databases, restart the Engine service (now secondary for every AG).
          4. Wait until all those databases are back and SYNCHRONIZED (async: SYNCHRONIZING); report the
             certificate SQL Server loaded at startup.
          Any failure stops the sequence; remaining servers are listed and not restarted.
          At the end the primary of every AG is logged. AGs are not failed back.
        FCI: not restarted - the SQL Server role must be restarted/moved through the cluster.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory)][object[]]$Server,
        [ValidateSet('Standalone', 'AvailabilityGroup', 'AG', 'FCI')][string]$TopologyType = 'Standalone',
        [hashtable]$Config = (Get-SqlCertConfig)
    )

    if ($TopologyType -eq 'AG') { $TopologyType = 'AvailabilityGroup' }
    $rr = $Config.RollingRestart
    $seconds = { param($sw) '{0:N0} s' -f $sw.Elapsed.TotalSeconds }

    # Certificate SQL Server loaded at startup - confirms the new certificate is in use after a restart.
    $reportLoaded = {
        param($s)
        $lc = Get-SqlLoadedCertificate -SqlInstance $s.SqlInstance
        if ($lc.Thumbprint)      { Write-SqlLog "$($s.Hostname): SQL Server loaded certificate $($lc.Thumbprint) at startup." 'Success' }
        elseif ($lc.SelfGenerated) { Write-SqlLog "$($s.Hostname): SQL Server loaded a self-generated certificate at startup - the configured certificate was not used. Check the SQL Server error log on $($s.Hostname)." 'Warning' }
        elseif ($lc.Error)       { Write-SqlLog "$($s.Hostname): could not read the error log to confirm the loaded certificate ($($lc.Error))." 'Warning' }
        else                     { Write-SqlLog "$($s.Hostname): no certificate line found in the error log after the restart." 'Warning' }
    }

    # --- FCI ------------------------------------------------------------------------------------------------
    if ($TopologyType -eq 'FCI') {
        foreach ($s in $Server) {
            $nodes = if ($s.PSObject.Properties['Targets'] -and @($s.Targets).Count) { @($s.Targets | ForEach-Object { $_.Hostname }) -join ', ' } else { $s.Hostname }
            Write-SqlLog "$($s.Hostname): failover cluster instance - not restarted automatically." 'Warning'
            Write-SqlLog "$($s.Hostname): restarting the Engine service directly would look like a failure to the cluster (it may restart it or fail it over). The certificate is on all nodes ($nodes); the instance currently runs on $($s.ComputerName)." 'Warning'
            Write-SqlLog "$($s.Hostname): to use it, in Failover Cluster Manager take the SQL Server role offline and bring it online, or move it to another node." 'Warning'
        }
        return
    }

    # --- Standalone -----------------------------------------------------------------------------------------
    if ($TopologyType -eq 'Standalone') {
        Write-SqlLog "Restart of $(@($Server).Count) standalone server(s): $(@($Server | ForEach-Object { $_.Hostname }) -join ', ')."
        foreach ($s in $Server) {
            $h = $s.Hostname
            if (-not $PSCmdlet.ShouldProcess($h, 'Restart Engine service')) { continue }
            try {
                $sw = [System.Diagnostics.Stopwatch]::StartNew()
                Write-SqlLog "${h}: restarting Engine service of $($s.SqlInstance) (dependent services such as SQL Server Agent are started again)..."
                Restart-SqlEngineService -Server $s -Label $h -TimeoutMinutes $rr.ServiceTimeoutMinutes
                Write-SqlLog "${h}: Engine service restarted ($(& $seconds $sw)). Waiting for SQL Server to answer..."
                $start = Wait-SqlOnline -SqlInstance $s.SqlInstance -TimeoutMinutes $rr.SyncTimeoutMinutes -PollSeconds $rr.PollSeconds -Label $h
                Write-SqlLog "${h}: SQL Server is answering (started $(([datetime]$start).ToString('HH:mm:ss')); $(& $seconds $sw) in total)." 'Success'
                & $reportLoaded $s
            }
            catch { Write-SqlLog "${h}: restart failed: $($_.Exception.Message)" 'Error' }
        }
        Write-SqlLog 'Restart finished.'
        return
    }

    # --- AvailabilityGroup rolling restart ------------------------------------------------------------------
    # Safety net: if anything leaves this function without its own final line (an error we didn't catch,
    # or break/continue escaping from a called module), say so and where it was instead of going quiet.
    $ended = $false
    try {
        Write-SqlLog "Rolling restart of $(@($Server).Count) AG replica server(s). Checking AG roles and health on every server first..."
        $order = New-Object System.Collections.Generic.List[object]
        foreach ($s in $Server) {
            try {
                $roles = @(Get-SqlLocalAgRole -SqlInstance $s.SqlInstance)
                $primaries   = @($roles | Where-Object { $_.Role -eq 'PRIMARY' } | ForEach-Object { $_.AgName })
                $secondaries = @($roles | Where-Object { $_.Role -ne 'PRIMARY' } | ForEach-Object { "$($_.AgName)$(if ($_.Role -ne 'SECONDARY') { " ($($_.Role))" })" })
                $health = Format-SqlAgHealth -Rows @(Get-SqlLocalAgDatabase -SqlInstance $s.SqlInstance)
                Write-SqlLog "$($s.Hostname): primary for $(if ($primaries.Count) { $primaries -join ', ' } else { 'no AG' }); secondary for $(if ($secondaries.Count) { $secondaries -join ', ' } else { 'no AG' }). $health."
                $order.Add([pscustomobject]@{ Server = $s; Primaries = $primaries.Count })
            }
            catch {
                Write-SqlLog "Rolling restart not started: cannot read AG state on $($s.Hostname): $($_.Exception.Message)" 'Error'
                $ended = $true; return
            }
        }
        $order = @($order | Sort-Object Primaries, { $_.Server.Hostname })
        Write-SqlLog "Restart order (fewest primaries first): $(($order | ForEach-Object { "$($_.Server.Hostname) ($($_.Primaries) primary AGs)" }) -join ', '). Per server: fail over its primary AGs, restart, wait until its AG databases are synchronized."

        $restarted = New-Object System.Collections.Generic.List[string]   # short host names, preferred failover targets
        $total = [System.Diagnostics.Stopwatch]::StartNew()
        for ($i = 0; $i -lt $order.Count; $i++) {
            $s = $order[$i].Server
            $h = $s.Hostname
            if (-not $PSCmdlet.ShouldProcess($h, 'Rolling restart: fail over primary AGs, restart Engine service, wait for synchronization')) { continue }
            $sw = [System.Diagnostics.Stopwatch]::StartNew()
            Write-SqlLog "${h}: ---- server $($i + 1) of $($order.Count) ----"
            try {
                # 1. Roles and failover targets - all checked before the first failover.
                Write-SqlLog "${h}: step 1/4 - checking AG roles and failover targets..."
                $primaryAgs = @(Get-SqlLocalAgRole -SqlInstance $s.SqlInstance | Where-Object { $_.Role -eq 'PRIMARY' } | ForEach-Object { $_.AgName })
                $moves = @(foreach ($ag in $primaryAgs) {
                    $t = Get-SqlFailoverTarget -SqlInstance $s.SqlInstance -AvailabilityGroup $ag -Prefer $restarted.ToArray()
                    Write-SqlLog "${h}: AG $ag will fail over to $($t.Replica) ($($t.Detail))$(if (@($t.Skipped).Count) { "; not used: $($t.Skipped -join '; ')" })."
                    [pscustomobject]@{ Ag = $ag; Target = $t.Replica }
                })
                if (-not $moves.Count) { Write-SqlLog "${h}: not primary for any AG - no failover needed." }

                # 2. Planned failovers.
                if ($moves.Count) { Write-SqlLog "${h}: step 2/4 - planned failover of $($moves.Count) AG(s) (no data loss, never forced)..." }
                else { Write-SqlLog "${h}: step 2/4 - skipped (no primary AGs)." }
                foreach ($m in $moves) {
                    $fw = [System.Diagnostics.Stopwatch]::StartNew()
                    Write-SqlLog "${h}: failing over AG $($m.Ag) to $($m.Target)..."
                    $target = @(Invoke-SqlDbaGuarded -Activity "Connect to $($m.Target)" -ScriptBlock {
                        Connect-DbaInstance -SqlInstance $m.Target -TrustServerCertificate -NonPooledConnection -MultiSubnetFailover -ErrorAction Stop -WarningAction SilentlyContinue
                    })[0]
                    if (-not $target) { throw "Could not connect to failover target $($m.Target)." }
                    try {
                        $null = Invoke-SqlDbaGuarded -Activity "Failover of AG $($m.Ag) to $($m.Target)" -ScriptBlock {
                            Invoke-DbaAgFailover -SqlInstance $target -AvailabilityGroup $m.Ag -EnableException -Confirm:$false
                        }
                    }
                    finally { try { $target.ConnectionContext.Disconnect() } catch { } }
                    Wait-SqlAgPrimary -SqlInstance $m.Target -AvailabilityGroup $m.Ag -TimeoutMinutes $rr.FailoverTimeoutMinutes -PollSeconds $rr.PollSeconds -Label $h
                    Write-SqlLog "${h}: AG $($m.Ag) is PRIMARY on $($m.Target) ($(& $seconds $fw))." 'Success'
                }

                # 3. Restart. Count the local AG databases first: after startup the wait needs all of them back.
                $before = @(Get-SqlLocalAgDatabase -SqlInstance $s.SqlInstance)
                $expected = $before.Count
                Write-SqlLog "${h}: step 3/4 - before restart: $(Format-SqlAgHealth -Rows $before). Restarting Engine service of $($s.SqlInstance) (SQL Server Agent too)..."
                $rw = [System.Diagnostics.Stopwatch]::StartNew()
                Restart-SqlEngineService -Server $s -Label $h -TimeoutMinutes $rr.ServiceTimeoutMinutes
                Write-SqlLog "${h}: Engine service restarted ($(& $seconds $rw))."

                # 4. Synchronized again before touching the next server.
                Write-SqlLog "${h}: step 4/4 - waiting until all $expected AG databases are back and synchronized (max $($rr.SyncTimeoutMinutes) min)..."
                $ww = [System.Diagnostics.Stopwatch]::StartNew()
                $health = Wait-SqlNodeSynchronized -SqlInstance $s.SqlInstance -ExpectedCount $expected -TimeoutMinutes $rr.SyncTimeoutMinutes -PollSeconds $rr.PollSeconds -Label $h
                Write-SqlLog "${h}: AG databases healthy again - $health ($(& $seconds $ww))." 'Success'
                & $reportLoaded $s

                $restarted.Add([string]$s.ComputerName)
                $restarted.Add(($h -split '\.')[0])
                Write-SqlLog "${h}: done ($(& $seconds $sw)).$(if ($i + 1 -lt $order.Count) { " Next: $($order[$i + 1].Server.Hostname)." })" 'Success'
            }
            catch {
                $left = @($order[$i..($order.Count - 1)] | ForEach-Object { $_.Server.Hostname })
                Write-SqlLog "Rolling restart stopped at ${h}: $($_.Exception.Message)" 'Error'
                Write-SqlLog "Not restarted (or not verified): $($left -join ', '). Check AG health before continuing manually." 'Error'
                $ended = $true; return
            }
        }

        # Where the primaries ended up (AGs are not failed back).
        $primaryOf = [ordered]@{}
        foreach ($o in $order) {
            try {
                foreach ($r in @(Get-SqlLocalAgRole -SqlInstance $o.Server.SqlInstance | Where-Object { $_.Role -eq 'PRIMARY' })) { $primaryOf[$r.AgName] = $o.Server.Hostname }
            }
            catch { }
        }
        $summary = if ($primaryOf.Count) { ($primaryOf.Keys | ForEach-Object { "$_ on $($primaryOf[$_])" }) -join ', ' } else { '(could not read)' }
        Write-SqlLog "Rolling restart complete in $('{0:N1}' -f $total.Elapsed.TotalMinutes) min: $(@($order | ForEach-Object { $_.Server.Hostname }) -join ', ') restarted. AG primaries now: $summary. AGs were not failed back." 'Success'
        $ended = $true
    }
    finally {
        if (-not $ended) {
            # try: when the job is being cancelled, writing may itself be refused.
            try {
                Write-SqlLog "Rolling restart ended unexpectedly (or was cancelled) - last step logged: $script:SqlLastLog" 'Error'
                Write-SqlLog 'Check AG health on every replica before continuing manually.' 'Error'
            }
            catch { }
        }
    }
}
