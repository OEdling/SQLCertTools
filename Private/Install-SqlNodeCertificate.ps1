function Install-SqlNodeCertificate {
    # One plan entry: request a certificate in CurrentUser on this machine, move it as PFX to LocalMachine\My
    # on every target server, then configure SQL Server (or only grant key access), and clean up.
    # Targets: one server for standalone/AG replicas; every node of an FCI, which must all have the SAME
    # certificate (the configured thumbprint is part of the clustered instance's registry and follows it).
    # The certificate is imported on all targets before any of them is configured.
    # Only needs elevation when this machine is one of the targets.
    # Every log line starts with the server it concerns and says where a step ran.
    param($Node, [hashtable]$Config, [bool]$UseInSqlServer)

    $cc = $Config.Certificate
    # @(...) around the if: its output is unrolled, and one target would otherwise be a single object, whose
    # .Count throws under StrictMode.
    $targets = @(if ($Node.PSObject.Properties['Targets'] -and @($Node.Targets).Count) { $Node.Targets } else { $Node })
    $result = [ordered]@{
        Server = $Node.Hostname; Subject = $Node.Subject; Targets = @($targets | ForEach-Object { $_.Hostname }); Thumbprint = $null
        Imported = $false; Configured = $false; UseInSqlServer = $false; Success = $false; Error = $null
    }
    $h         = $Node.Hostname
    $here      = "this machine ($env:COMPUTERNAME)"
    $localName = [System.Net.Dns]::GetHostName()
    $work      = Join-Path ([System.IO.Path]::GetTempPath()) ('SqlCert_{0}_{1}' -f $Node.Hostname, [guid]::NewGuid().ToString('N'))
    $inf       = Join-Path $work 'request.inf'
    $req       = Join-Path $work 'request.req'
    $cer       = Join-Path $work 'certificate.cer'
    $pfx       = Join-Path $work 'certificate.pfx'
    $reqBefore = @(Get-ChildItem -Path 'Cert:\CurrentUser\REQUEST' -ErrorAction SilentlyContinue | ForEach-Object { $_.Thumbprint })
    $thumb     = $null
    $subjectDn = ConvertTo-SubjectDn -CommonName $Node.Subject -Organization ([string]$cc.Organization)
    $timeout   = [int]$cc.CertReqTimeoutSeconds
    $isLocal   = { param($t) [System.StringComparer]::OrdinalIgnoreCase.Equals($t.Hostname, $localName) }

    try {
        foreach ($t in $targets) {
            if ((& $isLocal $t) -and -not (Test-Elevated)) { throw "$($t.Hostname) is this machine - run elevated to import into LocalMachine\My." }
        }
        if (-not (Get-Command Export-PfxCertificate).Parameters.ContainsKey('CryptoAlgorithmOption')) {
            throw "Export-PfxCertificate on $here can't encrypt with AES256 (-CryptoAlgorithmOption needs Windows 10 1709 / Server 2019 or later). Not falling back to TripleDES."
        }

        $targetText = if ($targets.Count -gt 1) { " for $($targets.Count) servers ($(@($targets | ForEach-Object { $_.Hostname }) -join ', '))" } else { '' }
        Write-SqlLog "${h}: requesting certificate on ${here} (CurrentUser)${targetText}: $subjectDn; SAN $($Node.San -join ', ')"
        $null = New-Item -ItemType Directory -Path $work -Force

        $friendly = ([string]$cc.FriendlyName).Replace('{Subject}', $Node.Subject).Replace('{Hostname}', $Node.Hostname).Replace('{Date}', (Get-Date -Format 'yyyy-MM-dd')).Replace('"', '')
        $lines = @(
            '[Version]'
            'Signature="$Windows NT$"'
            ''
            '[NewRequest]'
            "Subject = `"$($subjectDn.Replace('"', '""'))`""
            'KeySpec = 1'
            "KeyLength = $($cc.KeyLength)"
            "HashAlgorithm = $($cc.HashAlgorithm)"
            'Exportable = TRUE'
            'MachineKeySet = FALSE'
            'SMIME = FALSE'
            'PrivateKeyArchive = FALSE'
            'UserProtected = FALSE'
            'UseExistingKeySet = FALSE'
            "ProviderName = `"$($cc.ProviderName)`""
            "ProviderType = $($cc.ProviderType)"
            'RequestType = PKCS10'
            'KeyUsage = 0xa0'
            "FriendlyName = `"$friendly`""
            ''
            '[EnhancedKeyUsageExtension]'
            'OID = 1.3.6.1.5.5.7.3.1'
            ''
            '[Extensions]'
            '2.5.29.17 = "{text}"'
        )
        $lines += @($Node.San | ForEach-Object {
            if (Test-IpAddress $_) { "_continue_ = `"ipaddress=$_&`"" } else { "_continue_ = `"dns=$_&`"" }
        })
        # No [RequestAttributes] CertificateTemplate here: certreq -new would look the template up in the
        # enrollment policy and reject a machine template for a user-context request
        # (CONTEXT_E_ROLENOTFOUND). The template is passed at submit instead (-attrib).
        Set-Content -LiteralPath $inf -Value $lines -Encoding Unicode

        $r = Invoke-CertReq -ArgumentList @('-new', '-q', '-f', $inf, $req) -TimeoutSeconds $timeout
        if ($r.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $req)) { throw "certreq -new on $here failed: $($r.Output)" }

        $r = Invoke-CertReq -ArgumentList @('-submit', '-q', '-f', '-config', $cc.CertificationAuthority, '-attrib', "CertificateTemplate:$($cc.Template)", $req, $cer) -TimeoutSeconds $timeout
        if ($r.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $cer)) {
            $requestId = if ($r.Output -match 'RequestId:\s*"?(\d+)') { $Matches[1] } else { $null }
            $idText = if ($requestId) { " Request ID $requestId." } else { '' }
            throw "certreq -submit to $($cc.CertificationAuthority) did not return a certificate (pending or denied).$idText The request's private key is removed in cleanup, so a request issued later can't be used - submit a new one. certreq: $($r.Output)"
        }

        $r = Invoke-CertReq -ArgumentList @('-accept', '-q', '-user', $cer) -TimeoutSeconds $timeout
        if ($r.ExitCode -ne 0) { throw "certreq -accept on $here failed: $($r.Output)" }

        $issued = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList $cer
        $thumb = $issued.Thumbprint
        $issued.Dispose()
        $result.Thumbprint = $thumb
        $local = Get-Item -LiteralPath "Cert:\CurrentUser\My\$thumb" -ErrorAction Stop
        if (-not $local.HasPrivateKey) { throw "Issued certificate $thumb has no private key in CurrentUser\My on $here." }
        Write-SqlLog "${h}: CA issued $thumb, expires $($local.NotAfter.ToString('yyyy-MM-dd')); held temporarily in CurrentUser\My on ${here}."

        $pw = New-RandomPassword
        # Cert:\ path, not the object: under PowerShell 7 the PKI cmdlets may run through Windows PowerShell
        # compatibility, where a certificate object doesn't survive serialization.
        $null = Export-PfxCertificate -Cert "Cert:\CurrentUser\My\$thumb" -FilePath $pfx -Password $pw -ChainOption EndEntityCertOnly -CryptoAlgorithmOption AES256_SHA256 -ErrorAction Stop
        $bytes = [System.IO.File]::ReadAllBytes($pfx)
        Remove-Item -LiteralPath $pfx -Force

        # Import on every target first; configure none of them if one import fails.
        foreach ($t in $targets) {
            $th = $t.Hostname
            if (& $isLocal $t) { $import = & $script:RemoteImportScript $bytes $pw }
            else { $import = Invoke-Command -ComputerName $t.ComputerName -ScriptBlock $script:RemoteImportScript -ArgumentList $bytes, $pw -ErrorAction Stop }
            if (-not $import.TempRemoved) { Write-SqlLog "${th}: temp PFX file $($import.TempPath) on $th could not be removed." 'Warning' }
            else { Write-SqlLog "${th}: temp PFX file $($import.TempPath) on $th removed." }
            if ($import.Thumbprint -ne $thumb) { throw "Import on $th returned thumbprint '$($import.Thumbprint)', expected $thumb." }
            Write-SqlLog "${th}: imported $thumb into LocalMachine\My on $th." 'Success'
        }
        $result.Imported = $true

        foreach ($t in $targets) {
            $th = $t.Hostname
            if ($UseInSqlServer) {
                # Configure as the SQL Server certificate (also grants the Engine account read on the key) + force encryption.
                $null = Set-DbaNetworkCertificate -SqlInstance $t.SqlInstance -Thumbprint $thumb -EnableException -Confirm:$false
                Write-SqlLog "${th}: SQL Server $($t.SqlInstance) now uses $thumb; Engine account has read on its private key on $th." 'Success'
                $null = Enable-DbaForceNetworkEncryption -SqlInstance $t.SqlInstance -EnableException -Confirm:$false
                Write-SqlLog "${th}: ForceEncryption enabled on SQL Server $($t.SqlInstance)." 'Success'
            }
            else {
                # Leave the configured certificate as it is; only give the Engine's virtual account read on the new key.
                if (& $isLocal $t) { $perm = & $script:KeyPermissionScript $thumb $t.InstanceName }
                else { $perm = Invoke-Command -ComputerName $t.ComputerName -ScriptBlock $script:KeyPermissionScript -ArgumentList $thumb, $t.InstanceName -ErrorAction Stop }
                Write-SqlLog "${th}: Engine account $($perm.Account) has read on the private key on $th ($($perm.KeyPath)). SQL Server $($t.SqlInstance) still uses its current certificate." 'Success'
            }
        }
        $result.Configured     = [bool]$UseInSqlServer
        $result.UseInSqlServer = [bool]$UseInSqlServer
        $result.Success        = $true
    }
    catch {
        $result.Error = $_.Exception.Message
        Write-SqlLog "${h}: $($result.Error)" 'Error'
    }
    finally {
        # Local certificate store: the issued cert and its key never stay in CurrentUser\My.
        if ($thumb) {
            $p = "Cert:\CurrentUser\My\$thumb"
            if (Test-Path -LiteralPath $p) {
                try { Remove-Item -LiteralPath $p -DeleteKey -Force -ErrorAction Stop; Write-SqlLog "${h}: cleanup on ${here}: removed $thumb and its key from CurrentUser\My." }
                catch { Write-SqlLog "${h}: cleanup on ${here}: could not remove $thumb from CurrentUser\My: $($_.Exception.Message)" 'Warning' }
            }
        }
        # Orphaned request objects (with keys) left by a failed submit/accept.
        foreach ($rq in @(Get-ChildItem -Path 'Cert:\CurrentUser\REQUEST' -ErrorAction SilentlyContinue | Where-Object { $reqBefore -notcontains $_.Thumbprint })) {
            try { Remove-Item -LiteralPath $rq.PSPath -DeleteKey -Force -ErrorAction Stop; Write-SqlLog "${h}: cleanup on ${here}: removed pending request $($rq.Subject) from CurrentUser\REQUEST." }
            catch { Write-SqlLog "${h}: cleanup on ${here}: could not remove pending request $($rq.Thumbprint): $($_.Exception.Message)" 'Warning' }
        }
        # Local files.
        if (Test-Path -LiteralPath $work) {
            Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
            if (Test-Path -LiteralPath $work) { Write-SqlLog "${h}: cleanup on ${here}: could not remove work folder $work" 'Warning' }
            else { Write-SqlLog "${h}: cleanup on ${here}: removed work folder $work." }
        }
    }
    [pscustomobject]$result
}
