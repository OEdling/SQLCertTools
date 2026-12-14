#
# SqlCertTools settings - SQL Server TLS certificate and SPN defaults.
# Override the path with $env:SQLCERTTOOLS_CONFIG (recommended: keep your own copy outside the module
# folder, so a module update does not overwrite it).
#
# BEFORE FIRST USE: fill in Certificate.CertificationAuthority and Certificate.Template (and
# Certificate.Organization if you want O= in the subject). Checks and SPN work run without them;
# requesting a certificate does not.
#
# Name lists use tokens:
#   {Hostname}      NetBIOS name of the server           (Server.*)
#   {Fqdn}          FQDN of the server                   (Server.*)
#   {ClusterName}   WSFC cluster name (FCI: virtual network name)
#   {ClusterFqdn}   FQDN of the above
#   {ListenerName}  AG listener name    - entry expands once per listener
#   {ListenerFqdn}  AG listener FQDN    - entry expands once per listener
#   {San}           One extra SAN typed in the GUI       (ExtraSan.*)
#   {SSASAlias}, {SSASAliasFqdn}  One SSAS DNS alias typed in the GUI (Ssas.AliasSpn)
#   {Port}          Port below
#   {ReplicaPort}   ReplicaPort below (AG endpoint)
# SPN entries are without service class; SpnServiceClass is prefixed ('MSSQLSvc/' + entry).
# All names are compared case-insensitively and generated in lower case.
#
@{
    # Fallback port for SPNs. Per-server SPNs use the instance's static TCP port (IPAll), listener SPNs the
    # listener's port, shared SPNs the port all nodes have in common; this is used when that is unknown,
    # dynamic, or differs between nodes.
    Port            = 1433
    ReplicaPort     = 5022
    SpnServiceClass = 'MSSQLSvc'

    # DNS suffix used to build FQDNs. Empty = the domain of each server (Win32_ComputerSystem.Domain).
    DnsDomain       = ''

    # Always expected on every server.
    Server = @{
        San = @('{Hostname}', '{Fqdn}')
        Spn = @('{Fqdn}', '{Fqdn}:{Port}')
    }

    # Additionally expected when the server is a cluster node.
    # Cluster SANs go on every node's certificate. Cluster SPNs go on the shared Engine service account.
    Cluster = @{
        San = @('{ClusterName}', '{ClusterFqdn}')
        Spn = @('{ClusterFqdn}', '{ClusterFqdn}:{Port}')
    }

    # Additionally expected on every server hosting an AG replica. SANs go on that server's certificate.
    # SPNs with a server token ({Hostname}/{Fqdn}) go on that server's Engine account; the others
    # (listeners) on the shared Engine service account. Tokens as in Server/Cluster plus {ReplicaPort}.
    AvailabilityGroup = @{
        San = @('{ListenerName}', '{ListenerFqdn}')
        Spn = @('{Fqdn}:{ReplicaPort}', '{ListenerFqdn}', '{ListenerFqdn}:{Port}')
    }

    # Per extra SAN entered in the GUI (comma separated).
    ExtraSan = @{
        San = @('{San}')
        Spn = @('{San}', '{San}:{Port}')
    }

    # SQL Server Analysis Services - checked only where an SSAS service is found; no certificate involved.
    # Entries are host names without service class. Named instances get ':<instance>' appended (SSAS puts
    # the instance name where other services put a port). When a named instance exists, the same host names
    # get a Browser SPN (BrowserSpnServiceClass, no instance part) on the SQL Server Browser account.
    # Virtual and built-in accounts (incl. LOCAL SERVICE) register on the computer account.
    #   {SSASAlias} / {SSASAliasFqdn}   one DNS alias typed in the GUI's SSAS alias box, short and FQDN
    Ssas = @{
        SpnServiceClass        = 'MSOLAPSvc.3'
        BrowserSpnServiceClass = 'MSOLAPDisco.3'
        Spn                    = @('{Hostname}', '{Fqdn}')
        AliasSpn               = @('{SSASAlias}', '{SSASAliasFqdn}')
    }

    Certificate = @{
        # REQUIRED for certificate requests. certreq -config value: '<CA host>\<CA name>',
        # e.g. 'ca01.contoso.com\Contoso Issuing CA'. List the CAs in your forest with: certutil -dump
        CertificationAuthority = ''
        # REQUIRED for certificate requests. Template short name (the name, not the display name),
        # e.g. 'SQLServerTLS'. Must allow subject from request and exportable private key
        # (the key is generated in CurrentUser on the machine running the tool and moved as PFX
        # to LocalMachine\My on each SQL Server). The user running the tool needs Enroll.
        # List the templates a CA offers with: certutil -CATemplates -config '<CA host>\<CA name>'
        Template               = ''
        # Optional. O= in the subject (CN=<fqdn>, O=<organization>), e.g. 'Contoso AB'. '' leaves O out.
        Organization           = ''
        KeyLength              = 3072
        HashAlgorithm          = 'SHA256'
        ProviderName           = 'Microsoft RSA SChannel Cryptographic Provider'
        ProviderType           = 12
        # Tokens: {Subject} (FQDN used as CN), {Hostname}, {Date} (yyyy-MM-dd)
        FriendlyName           = 'SQL Server TLS {Subject} {Date}'
        # Each certreq call (new, submit, accept) is stopped after this many seconds.
        CertReqTimeoutSeconds  = 300
    }

    # GUI defaults for the checkboxes next to "Request and import certificate".
    # UseInSqlServer: configure the new certificate in SQL Server + enable force encryption. $false: import
    # only and give the Engine's virtual account read on the key; SQL Server keeps its current certificate.
    UseInSqlServer    = $true
    RestartService    = $false
    # RemoveOldCertificate: GUI default for "Remove old certificate" - after the new certificate is configured
    # and SQL Server has loaded it (restart), remove the previously configured certificate from LocalMachine\My.
    RemoveOldCertificate = $false

    # Rolling restart of AG replicas (Restart Engine service, topology AvailabilityGroup):
    # planned failover of the server's primary AGs, restart, wait until its AG databases are synchronized.
    RollingRestart = @{
        FailoverTimeoutMinutes = 5
        ServiceTimeoutMinutes  = 10   # max wait for the Engine service to stop, and again to start
        SyncTimeoutMinutes     = 30
        PollSeconds            = 10
    }

    # Configured certificate is flagged when it expires within this many days.
    ExpiryWarningDays = 30
}
