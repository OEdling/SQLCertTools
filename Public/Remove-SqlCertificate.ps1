function Remove-SqlCertificate {
    <#
        .SYNOPSIS
        Removes certificates (with their private keys) from LocalMachine\My on SQL Servers, over WinRM.
        .DESCRIPTION
        A certificate that a SQL Server instance on that server is configured to use is never removed
        (Status InUse); the check reads the instances' SuperSocketNetLib\Certificate values on the server
        itself, at removal time. Takes ComputerName + Thumbprint from the pipeline, e.g. rows from
        Get-SqlCertSpnReport .StoreRows. Returns one result per certificate: ComputerName, Thumbprint,
        Subject, Status (Removed / NotFound / InUse / Error), Detail.
        .EXAMPLE
        $report.StoreRows | Where-Object { $_.Status -eq 'Expired' -and $_.CanRemove } | Remove-SqlCertificate -WhatIf
        .EXAMPLE
        Remove-SqlCertificate -ComputerName sql01 -Thumbprint 3F2A...
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory, ValueFromPipelineByPropertyName)][string]$ComputerName,
        [Parameter(Mandatory, ValueFromPipelineByPropertyName)][string]$Thumbprint
    )

    process {
        $tp = $Thumbprint.Trim().ToUpperInvariant()
        $isLocal = [System.StringComparer]::OrdinalIgnoreCase.Equals(($ComputerName -split '\.')[0], $env:COMPUTERNAME)
        $where = if ($isLocal) { "this machine ($env:COMPUTERNAME)" } else { $ComputerName }
        if (-not $PSCmdlet.ShouldProcess("$tp on $where", 'Remove certificate and private key from LocalMachine\My')) { return }

        try {
            if ($isLocal) {
                if (-not (Test-Elevated)) { throw "Removing a certificate from this machine's LocalMachine store requires an elevated console." }
                $r = & $script:RemoveCertScript $tp
            }
            else {
                $r = Invoke-Command -ComputerName $ComputerName -ScriptBlock $script:RemoveCertScript -ArgumentList $tp -ErrorAction Stop
            }
            $r = @($r)[0]
            $out = [pscustomobject]@{ ComputerName = $ComputerName; Thumbprint = $tp; Subject = $r.Subject; Status = [string]$r.Status; Detail = [string]$r.Detail }
        }
        catch {
            $out = [pscustomobject]@{ ComputerName = $ComputerName; Thumbprint = $tp; Subject = $null; Status = 'Error'; Detail = "WinRM: $($_.Exception.Message)" }
        }

        $level = switch ($out.Status) { 'Removed' { 'Success' } 'NotFound' { 'Info' } default { 'Warning' } }
        $subj = if ($out.Subject) { " ($($out.Subject))" } else { '' }
        Write-SqlLog "${ComputerName}: certificate $tp$subj - $($out.Status): $($out.Detail)" $level
        $out
    }
}
