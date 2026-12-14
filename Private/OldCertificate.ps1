function Remove-SqlOldCertificate {
    # -RemoveOldCertificate: per target, remove the previously configured certificate.
    # Restarted by the tool: removed once SQL Server has loaded the new certificate (error log); kept if it
    # hasn't, since the restart then showed a problem and the old one is the way back.
    # Not restarted (no -RestartService, or FCI): removed right away. The running instance keeps the
    # certificate it loaded at startup; the new one is used from the next start.
    param([object[]]$Plan, [object[]]$Result, [string]$TopologyType, [bool]$Restarted)
    foreach ($p in $Plan) {
        $res = @($Result | Where-Object { $_.Server -eq $p.Hostname })[0]
        $new = if ($res -and $res.Thumbprint) { ([string]$res.Thumbprint).ToUpperInvariant() } else { $null }
        $targets = if ($p.PSObject.Properties['Targets'] -and @($p.Targets).Count) { @($p.Targets) } else { @($p) }
        foreach ($t in $targets) {
            $h = $t.Hostname
            $old = if ($t.PSObject.Properties['OldThumbprint'] -and $t.OldThumbprint) { ([string]$t.OldThumbprint).Trim().ToUpperInvariant() } else { $null }
            if (-not $old) { Write-SqlLog "${h}: no previously configured certificate - nothing to remove."; continue }
            if (-not $new -or $old -eq $new) { continue }
            if ($TopologyType -eq 'FCI' -or -not $Restarted) {
                $how = if ($TopologyType -eq 'FCI') { 'the SQL Server role is restarted in the cluster' } else { 'the Engine service is restarted' }
                Write-SqlLog "${h}: removing the old certificate ($old) now, before a restart. SQL Server keeps the certificate it loaded until $how and uses the new one from then on - with no old certificate to switch back to if the new one fails to load." 'Warning'
                $null = Remove-SqlCertificate -ComputerName $t.ComputerName -Thumbprint $old -Confirm:$false
                continue
            }
            $lc = Get-SqlLoadedCertificate -SqlInstance $t.SqlInstance
            $loaded = if ($lc.Thumbprint) { ([string]$lc.Thumbprint).ToUpperInvariant() } else { $null }
            if ($loaded -ne $new) {
                $what = if ($lc.Error) { "error log not readable: $($lc.Error)" } elseif ($loaded) { "loaded: $loaded" } else { 'no loaded certificate found in the error log' }
                Write-SqlLog "${h}: old certificate $old kept - SQL Server hasn't confirmed loading the new certificate ($what)." 'Warning'
                continue
            }
            Write-SqlLog "${h}: SQL Server runs with the new certificate - removing the old one ($old)..."
            $null = Remove-SqlCertificate -ComputerName $t.ComputerName -Thumbprint $old -Confirm:$false
        }
    }
}
