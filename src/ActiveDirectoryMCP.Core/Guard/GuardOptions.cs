namespace ActiveDirectoryMCP.Core.Guard;

/// <summary>
/// Configuration section <c>ActiveDirectoryMCP:Guard</c> (fork extension). The guard refuses writes to Tier-0 objects and, when a write scope is
/// set, writes outside it. It protects against mistakes of the model, not against a hostile user: AD ACLs remain the security boundary.
/// </summary>
/// <remarks>
/// The guard is read only from the configuration files (appsettings.json next to the exe and %APPDATA%\ActiveDirectoryMCP\config.json),
/// never from ADMCP__* environment variables or tool parameters, so an MCP client configuration cannot switch it off.
/// </remarks>
public sealed class GuardOptions
{
    public const string SectionName = "ActiveDirectoryMCP:Guard";

    /// <summary>Master switch. When false, every write passes as in upstream ActiveDirectoryMCP.</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>Refuse writes to Tier-0 objects: privileged groups and their members, adminCount=1, domain controllers, AdminSDHolder, krbtgt, GPOs that apply to the domain root or the Domain Controllers OU.</summary>
    public bool ProtectTier0 { get; set; } = true;

    /// <summary>Distinguished names under which writes are allowed. Empty means no OU restriction.</summary>
    public List<string> WriteScope { get; set; } = [];

    /// <summary>Further objects to treat as Tier-0: distinguished names (the object and everything below it), objectGUIDs or sAMAccountNames.</summary>
    public List<string> ProtectedObjects { get; set; } = [];

    /// <summary>sAMAccountNames of further groups whose (nested) members are Tier-0. Groups with a dynamic RID go here.</summary>
    public List<string> ProtectedGroups { get; set; } = ["DnsAdmins"];

    /// <summary>Refuse every change to a certification authority (CA settings, permissions, revocation, CRLs, service restart).</summary>
    public bool ProtectCa { get; set; } = true;

    /// <summary>Allow writes in the configuration and schema partitions (certificate templates, sites, subnets).</summary>
    public bool AllowConfigurationPartitionWrites { get; set; }

    /// <summary>DNS zones (exact names, or a trailing <c>*</c> as a prefix wildcard) that are never changed. The zone of an Active Directory domain is never removed, whatever this list says.</summary>
    public List<string> ProtectedDnsZones { get; set; } = ["_msdcs.*"];
}
