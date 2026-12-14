function Get-SqlLoadedCertificate {
    # Certificate SQL Server loaded at its last startup, from the current error log only (log 0, filtered by
    # xp_readerrorlog itself, so it stays fast). The startup line is either
    #   The certificate [Cert Hash(sha1) "<thumbprint>"] was successfully loaded for encryption.
    # or
    #   A self-generated certificate was successfully loaded for encryption.
    # Found = $false when the current log no longer has the line (log cycled since startup).
    param([Parameter(Mandatory)][string]$SqlInstance)

    $r = [ordered]@{ SqlInstance = $SqlInstance; Found = $false; Thumbprint = $null; SelfGenerated = $false; LogDate = $null; Error = $null }
    try {
        $rows = Invoke-SqlQuery -SqlInstance $SqlInstance -Query "EXEC sys.xp_readerrorlog 0, 1, N'loaded for encryption';"
        $last = @($rows | Sort-Object LogDate) | Select-Object -Last 1
        if ($last) {
            $r.Found   = $true
            $r.LogDate = $last.LogDate
            if ([string]$last.Text -match 'Cert Hash\(sha1\)\s*"([0-9A-Fa-f]+)"') { $r.Thumbprint = $Matches[1].ToUpperInvariant() }
            elseif ([string]$last.Text -match 'self-generated')                  { $r.SelfGenerated = $true }
        }
    }
    catch { $r.Error = $_.Exception.Message }
    [pscustomobject]$r
}
