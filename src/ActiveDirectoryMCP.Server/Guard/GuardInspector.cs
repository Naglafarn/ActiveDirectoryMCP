using System.Collections.Concurrent;
using System.Xml.Linq;
using ActiveDirectoryMCP.Core.Execution;
using ActiveDirectoryMCP.Core.Guard;
using ActiveDirectoryMCP.Core.Ldap;

namespace ActiveDirectoryMCP.Server.Guard;

/// <summary>
/// Reads what the guard needs to decide (fork extension). Every read goes to the undecorated executor, so the guard never checks its own reads.
/// </summary>
public sealed class GuardInspector
{
    private static readonly string[] ObjectProperties = ["distinguishedName", "objectGUID", "sAMAccountName", "objectSid", "adminCount", "primaryGroupID"];

    private readonly IAdCommandExecutor _inner;
    private readonly GuardPolicy _policy;
    private readonly ConcurrentDictionary<string, string> _configurationNc = new(StringComparer.OrdinalIgnoreCase);

    public GuardInspector(IAdCommandExecutor inner, GuardPolicy policy)
    {
        _inner = inner;
        _policy = policy;
    }

    /// <summary>The object named by an -Identity value (GUID, DN or sAMAccountName), with the Tier-0 groups it is a nested member of.</summary>
    public async Task<GuardTarget> InspectAsync(object identity, string? server, bool deleted, CancellationToken ct)
    {
        var read = AdCommand.Create(AdCmdlets.GetADObject).With("Identity", IdentityText(identity)).With("Server", server)
            .With("Properties", deleted ? [.. ObjectProperties, "lastKnownParent", "isDeleted"] : ObjectProperties);
        if (deleted)
        {
            read.Switch("IncludeDeletedObjects");
        }

        var record = (await _inner.InvokeAsync(read, ct).ConfigureAwait(false)).FirstOrDefault()
            ?? throw new AdCommandException(AdErrorKind.NotFound, AdCmdlets.GetADObject, $"Guard: the object {identity} was not found.");

        var dn = record.GetString("distinguishedName") ?? string.Empty;
        if (deleted && record.GetString("lastKnownParent") is { } parent)
        {
            // A deleted object's DN is in Deleted Objects; judge it by where it comes back to.
            dn = $"CN=restored,{parent}";
        }

        var groups = deleted ? [] : await Tier0GroupsAsync(record.GetString("distinguishedName") ?? dn, server, ct).ConfigureAwait(false);
        return new GuardTarget(
            dn,
            record.GetGuid("objectGUID"),
            record.GetString("sAMAccountName"),
            record.GetString("objectSid"),
            record.GetInt64("adminCount"),
            record.GetInt64("primaryGroupID"),
            groups);
    }

    /// <summary>Names of the Tier-0 groups that contain <paramref name="dn"/>, directly or nested (LDAP_MATCHING_RULE_IN_CHAIN, this domain only).</summary>
    public async Task<IReadOnlyList<string>> Tier0GroupsAsync(string dn, string? server, CancellationToken ct)
    {
        var filter = $"(&(objectClass=group)(member:1.2.840.113556.1.4.1941:={LdapFilter.Escape(dn)}))";
        var groups = await _inner.InvokeAsync(
            AdCommand.Create(AdCmdlets.GetADObject).With("LDAPFilter", filter).With("Server", server).With("Properties", new[] { "objectSid", "sAMAccountName", "adminCount" }),
            ct).ConfigureAwait(false);

        return groups
            .Where(g => (g.GetString("objectSid") is { } sid && GuardPolicy.IsTier0Sid(sid)) || _policy.IsProtectedGroupName(g.GetString("sAMAccountName")))
            .Select(g => g.GetString("sAMAccountName") ?? g.GetString("distinguishedName") ?? "?")
            .ToList();
    }

    /// <summary>The containers (OUs, domain roots, sites) a GPO is linked to, in the domain of <paramref name="domainDn"/> and in the forest's sites.</summary>
    public async Task<IReadOnlyList<string>> GpoLinksAsync(Guid gpo, string? domainDn, string? server, CancellationToken ct)
    {
        var filter = $"(gPLink=*{LdapFilter.Escape("{" + gpo + "}")}*)";
        var links = new List<string>();
        var domainSearch = AdCommand.Create(AdCmdlets.GetADObject).With("LDAPFilter", filter).With("Server", server).With("SearchBase", domainDn);
        links.AddRange((await _inner.InvokeAsync(domainSearch, ct).ConfigureAwait(false)).Select(r => r.GetString("distinguishedName")).OfType<string>());

        var configuration = await ConfigurationNcAsync(server, ct).ConfigureAwait(false);
        if (configuration is not null)
        {
            var siteSearch = AdCommand.Create(AdCmdlets.GetADObject).With("LDAPFilter", filter).With("Server", server).With("SearchBase", "CN=Sites," + configuration);
            links.AddRange((await _inner.InvokeAsync(siteSearch, ct).ConfigureAwait(false)).Select(r => r.GetString("distinguishedName")).OfType<string>());
        }

        return links;
    }

    /// <summary>
    /// True when <paramref name="zone"/> is the DNS name of a domain of the forest (a crossRef with that dnsRoot). When the configuration
    /// partition cannot be read, the zone counts as a domain zone, so the guard refuses rather than guesses.
    /// </summary>
    public async Task<bool> IsDomainZoneAsync(string zone, string? server, CancellationToken ct)
    {
        var configuration = await ConfigurationNcAsync(server, ct).ConfigureAwait(false);
        if (configuration is null)
        {
            return true;
        }

        var filter = $"(&(objectClass=crossRef)(dnsRoot={LdapFilter.Escape(zone.TrimEnd('.'))}))";
        var search = AdCommand.Create(AdCmdlets.GetADObject).With("LDAPFilter", filter).With("Server", server).With("SearchBase", "CN=Partitions," + configuration);
        return (await _inner.InvokeAsync(search, ct).ConfigureAwait(false)).Count > 0;
    }

    /// <summary>The GPO a GPO backup belongs to, from bkupInfo.xml in &lt;path&gt;\{backupId}.</summary>
    public static Guid? GpoOfBackup(string? path, object? backupId)
    {
        if (string.IsNullOrEmpty(path) || backupId is null)
        {
            return null;
        }

        var id = backupId is Guid g ? g.ToString("B") : backupId.ToString()!;
        if (!id.StartsWith('{'))
        {
            id = "{" + id + "}";
        }

        var file = Path.Combine(Environment.ExpandEnvironmentVariables(path), id, "bkupInfo.xml");
        if (!File.Exists(file))
        {
            return null;
        }

        var value = XDocument.Load(file).Descendants().FirstOrDefault(e => e.Name.LocalName == "GPOGuid")?.Value;
        return Guid.TryParse(value?.Trim('{', '}'), out var gpo) ? gpo : null;
    }

    private async Task<string?> ConfigurationNcAsync(string? server, CancellationToken ct)
    {
        var key = server ?? string.Empty;
        if (_configurationNc.TryGetValue(key, out var cached))
        {
            return cached;
        }

        var rootDse = (await _inner.InvokeAsync(AdCommand.Create(AdCmdlets.GetADRootDSE).With("Server", server), ct).ConfigureAwait(false)).FirstOrDefault();
        var nc = rootDse?.GetString("configurationNamingContext");
        if (nc is not null)
        {
            _configurationNc[key] = nc;
        }

        return nc;
    }

    private static string IdentityText(object identity) => identity switch
    {
        Guid g => g.ToString(),
        AdRecord r => r.GetString("objectGUID") ?? r.GetString("distinguishedName") ?? r.ToString()!,
        _ => identity.ToString() ?? string.Empty,
    };
}
