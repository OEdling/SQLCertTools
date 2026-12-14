# Row type for the SPN grid: a real .NET class so the Remove checkbox can bind two-way.
if (-not ('SqlCertTools.SpnRow' -as [type])) {
    Add-Type -TypeDefinition @'
namespace SqlCertTools
{
    public class SpnRow
    {
        public bool    Remove            { get; set; }
        public bool    CanRemove         { get; set; }
        public string  Account           { get; set; }
        public string  Spn               { get; set; }
        public string  Source            { get; set; }
        public string  Status            { get; set; }
        public string  Detail            { get; set; }
        public string  Sid               { get; set; }
        public string  NtAccount         { get; set; }
        public string  DistinguishedName { get; set; }
        public string  DomainDns         { get; set; }
        public bool?   CanWriteSpn       { get; set; }
    }
}
'@
}

# Row type for the Computer store grid. A new class name whenever its properties change: a type can't be
# redefined in a running session, and a session that loaded an older module version keeps the old one.
if (-not ('SqlCertTools.StoreRow' -as [type])) {
    Add-Type -TypeDefinition @'
namespace SqlCertTools
{
    public class StoreRow
    {
        public bool    Remove        { get; set; }
        public bool    CanRemove     { get; set; }
        public string  Server        { get; set; }
        public string  ComputerName  { get; set; }
        public string  Subject       { get; set; }
        public string  DnsNames      { get; set; }
        public string  Issuer        { get; set; }
        public string  Template      { get; set; }
        public string  Expires       { get; set; }
        public string  Key           { get; set; }
        public string  UsedBy        { get; set; }
        public string  Thumbprint    { get; set; }
        public string  FriendlyName  { get; set; }
        public string  Status        { get; set; }
        public string  Detail        { get; set; }
    }
}
'@
}
