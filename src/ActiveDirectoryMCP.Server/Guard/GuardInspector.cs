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
    /// <summary>adminCount=1, or a primary group from <see cref="GuardPolicy.Tier0DomainRids"/>.</summary>
    private static readonly string Tier0BelowFilter =
        "(|(adminCount=1)" + string.Concat(GuardPolicy.Tier0DomainRids.Order().Select(r => $"(primaryGroupID={r})")) + ")";

    private static readonly string[] ObjectProperties = ["distinguishedName", "objectGUID", "sAMAccountName", "objectSid", "adminCount", "primaryGroupID"];

    private readonly IAdCommandExecutor _inner;
    private readonly GuardPolicy _policy;
    private readonly ConcurrentDictionary<string, string> _configurationNc = new(StringComparer.OrdinalIgnoreCase);

    public GuardInspector(IAdCommandExecutor inner, GuardPolicy policy)
    {
        _inner = inner;
        _policy = policy;
    }

    /// <summary>
    /// The object named by an -Identity value (objectGUID or distinguished name, as the edit engine passes them), with the Tier-0 groups it is a
    /// nested member of. A deleted object is judged by where it comes back to: <paramref name="restoreTo"/> when given, otherwise its last known parent.
    /// </summary>
    public async Task<GuardTarget> InspectAsync(object identity, string? server, bool deleted, CancellationToken ct, string? restoreTo = null)
    {
        var read = AdCommand.Create(AdCmdlets.GetADObject).With("Identity", IdentityText(identity)).With("Server", server)
            .With("Properties", deleted ? [.. ObjectProperties, "lastKnownParent", "msDS-LastKnownRDN", "isDeleted"] : ObjectProperties);
        if (deleted)
        {
            read.Switch("IncludeDeletedObjects");
        }

        var record = (await _inner.InvokeAsync(read, ct).ConfigureAwait(false)).FirstOrDefault()
            ?? throw new AdCommandException(AdErrorKind.NotFound, AdCmdlets.GetADObject, $"Guard: the object {identity} was not found.");

        var dn = record.GetString("distinguishedName") ?? string.Empty;
        if (deleted && (restoreTo ?? record.GetString("lastKnownParent")) is { } parent)
        {
            // A deleted object's DN is in Deleted Objects. Its last known RDN keeps a Group Policy container recognizable as its GPO.
            var rdn = record.GetString("msDS-LastKnownRDN") is { Length: > 0 } last ? last : "restored";
            dn = $"CN={rdn.Replace(",", "\\,", StringComparison.Ordinal).Replace(";", "\\;", StringComparison.Ordinal)},{parent}";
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

    /// <summary>
    /// The distinguished name as Active Directory spells it, for a container given by the caller (DN in any escaping, or objectGUID), so the
    /// policy compares canonical names. Null when the value is empty or the object cannot be found: the caller refuses (fail closed).
    /// </summary>
    public async Task<string?> CanonicalDnAsync(object? value, string? server, CancellationToken ct)
    {
        var text = value switch
        {
            null => null,
            Guid g => g.ToString(),
            _ => value.ToString(),
        };
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        try
        {
            var read = AdCommand.Create(AdCmdlets.GetADObject).With("Identity", text.Trim()).With("Server", server);
            return (await _inner.InvokeAsync(read, ct).ConfigureAwait(false)).FirstOrDefault()?.GetString("distinguishedName");
        }
        catch (AdCommandException ex) when (ex.Kind == AdErrorKind.NotFound)
        {
            return null;
        }
    }

    /// <summary>The first Tier-0 object below <paramref name="dn"/> (adminCount=1 or a Tier-0 primary group such as domain controllers), or null.</summary>
    /// <remarks>
    /// With <paramref name="domainControllersOnly"/> only domain controller accounts count: objects with adminCount=1 have inheritance turned off
    /// by SDProp, so an ACL change on their parent does not reach them.
    /// </remarks>
    public async Task<string?> Tier0BelowAsync(string dn, string? server, CancellationToken ct, bool domainControllersOnly = false)
    {
        var search = AdCommand.Create(AdCmdlets.GetADObject).With("SearchBase", dn).With("SearchScope", "Subtree").With("Server", server)
            .With("LDAPFilter", domainControllersOnly ? "(|(primaryGroupID=516)(primaryGroupID=521))" : Tier0BelowFilter).With("ResultSetSize", 1);
        return (await _inner.InvokeAsync(search, ct).ConfigureAwait(false)).Select(r => r.GetString("distinguishedName")).FirstOrDefault(d => d is not null);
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

        // Without the configuration partition the site links are unknown: refuse rather than miss a GPO that applies to domain controllers.
        var configuration = await ConfigurationNcAsync(server, ct).ConfigureAwait(false)
            ?? throw new AdCommandException(AdErrorKind.AccessDenied, AdCmdlets.GetADRootDSE, $"{GuardDenied.Marker}: the configuration partition could not be read, so the site links of GPO {{{gpo}}} are unknown.");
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
    /// <remarks>
    /// Asked on the DNS server first (it is a DC for AD-integrated zones), then on the server's default domain controller when the DNS server
    /// does not answer as a DC. When neither answers the zone counts as a domain zone (fail closed).
    /// </remarks>
    public async Task<bool> IsDomainZoneAsync(string zone, string? server, CancellationToken ct)
    {
        foreach (var candidate in server is null ? new string?[] { null } : [server, null])
        {
            try
            {
                var configuration = await ConfigurationNcAsync(candidate, ct).ConfigureAwait(false);
                if (configuration is null)
                {
                    continue;
                }

                var filter = $"(&(objectClass=crossRef)(dnsRoot={LdapFilter.Escape(zone.TrimEnd('.'))}))";
                var search = AdCommand.Create(AdCmdlets.GetADObject).With("LDAPFilter", filter).With("Server", candidate).With("SearchBase", "CN=Partitions," + configuration);
                return (await _inner.InvokeAsync(search, ct).ConfigureAwait(false)).Count > 0;
            }
            catch (AdCommandException ex) when (ex.Kind != AdErrorKind.AccessDenied)
            {
                // Not a DC (or unreachable): try the next candidate.
            }
        }

        return true;
    }

    /// <summary>True when <paramref name="fqdn"/> is the dNSHostName of a domain controller (primary group Domain Controllers or Read-only DCs) of the domain <paramref name="domainDnsName"/>.</summary>
    public async Task<bool> IsDomainControllerHostAsync(string fqdn, string domainDnsName, string? server, CancellationToken ct)
    {
        var filter = $"(&(objectCategory=computer)(dNSHostName={LdapFilter.Escape(fqdn)})(|(primaryGroupID=516)(primaryGroupID=521)))";
        var search = AdCommand.Create(AdCmdlets.GetADObject).With("LDAPFilter", filter).With("Server", server).With("SearchBase", GuardedGpoFiles.DomainDn(domainDnsName));
        return (await _inner.InvokeAsync(search, ct).ConfigureAwait(false)).Count > 0;
    }

    /// <summary>The GPO a GPO backup belongs to, from bkupInfo.xml in &lt;path&gt;\{backupId}.</summary>
    public static Guid? GpoOfBackup(string? path, object? backupId)
    {
        if (string.IsNullOrEmpty(path) || backupId is null)
        {
            return null;
        }

        // Only a GUID becomes part of the path: no traversal through the backup id.
        Guid id;
        if (backupId is Guid g)
        {
            id = g;
        }
        else if (!Guid.TryParse(backupId.ToString()?.Trim('{', '}'), out id))
        {
            return null;
        }

        try
        {
            var file = Path.Combine(Environment.ExpandEnvironmentVariables(path), id.ToString("B"), "bkupInfo.xml");
            if (!File.Exists(file))
            {
                return null;
            }

            var value = XDocument.Load(file).Descendants().FirstOrDefault(e => e.Name.LocalName == "GPOGuid")?.Value;
            return Guid.TryParse(value?.Trim('{', '}'), out var gpo) ? gpo : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Xml.XmlException or ArgumentException)
        {
            // Unreadable backup: the GPO stays unknown and the guard refuses.
            return null;
        }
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
