using System.Text;

namespace ActiveDirectoryMCP.Core.Guard;

/// <summary>What the guard knows about one directory object that a write would change.</summary>
public sealed record GuardTarget(
    string DistinguishedName,
    Guid? ObjectGuid = null,
    string? SamAccountName = null,
    string? ObjectSid = null,
    long? AdminCount = null,
    long? PrimaryGroupId = null,
    IReadOnlyList<string>? Tier0GroupsInChain = null);

/// <summary>A refused write and why.</summary>
public sealed record GuardDenial(string Reason);

/// <summary>
/// Pure decisions of the guard (fork extension). Everything here works on values that were already read, so it can be unit tested without AD.
/// </summary>
public sealed class GuardPolicy
{
    /// <summary>RIDs of domain groups whose members are Tier-0 (Enterprise Read-only DCs, Domain Admins, Domain Controllers, Schema Admins, Enterprise Admins, Read-only DCs, Cloneable DCs, Key Admins, Enterprise Key Admins).</summary>
    public static readonly IReadOnlySet<int> Tier0DomainRids = new HashSet<int> { 498, 512, 516, 518, 519, 521, 522, 526, 527 };

    /// <summary>Builtin groups whose members are Tier-0 (Administrators, Account/Server/Print/Backup Operators, Cryptographic Operators).</summary>
    public static readonly IReadOnlySet<string> Tier0BuiltinSids = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "S-1-5-32-544", "S-1-5-32-548", "S-1-5-32-549", "S-1-5-32-550", "S-1-5-32-551", "S-1-5-32-569",
    };

    /// <summary>Default Domain Policy and Default Domain Controllers Policy.</summary>
    public static readonly IReadOnlySet<Guid> Tier0Gpos = new HashSet<Guid>
    {
        Guid.Parse("31B2F340-016D-11D2-945F-00C04FB984F9"),
        Guid.Parse("6AC1786C-016F-11D2-945F-00C04FB984F9"),
    };

    private readonly GuardOptions _options;
    private readonly List<string[]> _scope;
    private readonly List<string[]> _protectedDns;
    private readonly HashSet<Guid> _protectedGuids = [];
    private readonly HashSet<string> _protectedNames = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _protectedGroups;

    public GuardPolicy(GuardOptions options)
    {
        _options = options;
        _protectedGroups = new HashSet<string>(options.ProtectedGroups.Where(g => !string.IsNullOrWhiteSpace(g)).Select(g => g.Trim()), StringComparer.OrdinalIgnoreCase);
        _scope = options.WriteScope.Where(s => !string.IsNullOrWhiteSpace(s)).Select(Rdns).ToList();
        _protectedDns = [];
        foreach (var entry in options.ProtectedObjects.Where(s => !string.IsNullOrWhiteSpace(s)).Select(s => s.Trim()))
        {
            if (Guid.TryParse(entry, out var g))
            {
                _protectedGuids.Add(g);
            }
            else if (entry.Contains('='))
            {
                _protectedDns.Add(Rdns(entry));
            }
            else
            {
                _protectedNames.Add(entry);
            }
        }
    }

    public GuardOptions Options => _options;

    public bool Active => _options.Enabled;

    public bool HasScope => _scope.Count > 0;

    /// <summary>Checks a write to an existing object.</summary>
    public GuardDenial? CheckObject(GuardTarget target, string action)
    {
        if (!Active)
        {
            return null;
        }

        var partition = CheckPartition(target.DistinguishedName, action);
        if (partition is not null)
        {
            return partition;
        }

        if (_options.ProtectTier0 && Tier0Reason(target) is { } why)
        {
            return new GuardDenial($"{action} refused by the guard: {target.DistinguishedName} is a Tier-0 object ({why}).");
        }

        return CheckScope(target.DistinguishedName, action);
    }

    /// <summary>Checks a container that an object is created in, moved to or restored to.</summary>
    public GuardDenial? CheckContainer(string containerDn, string action)
    {
        if (!Active)
        {
            return null;
        }

        var partition = CheckPartition(containerDn, action);
        if (partition is not null)
        {
            return partition;
        }

        if (_options.ProtectTier0 && Tier0ContainerReason(containerDn) is { } why)
        {
            return new GuardDenial($"{action} refused by the guard: {containerDn} is a Tier-0 location ({why}).");
        }

        return CheckScope(containerDn, action);
    }

    /// <summary>Checks a GPO link or inheritance change on <paramref name="targetDn"/> (an OU, the domain root or a site).</summary>
    public GuardDenial? CheckLinkTarget(string targetDn, string action)
    {
        if (!Active)
        {
            return null;
        }

        if (_options.ProtectTier0)
        {
            if (IsDomainRoot(targetDn))
            {
                return new GuardDenial($"{action} refused by the guard: {targetDn} is the domain root, links there apply to Tier-0.");
            }

            if ((Tier0ContainerReason(targetDn) ?? ProtectedBelowReason(targetDn)) is { } why)
            {
                return new GuardDenial($"{action} refused by the guard: {targetDn} is a Tier-0 location ({why}).");
            }

            if (IsInConfiguration(targetDn))
            {
                return new GuardDenial($"{action} refused by the guard: {targetDn} is a site; site links apply to domain controllers.");
            }
        }

        return CheckScope(targetDn, action);
    }

    /// <summary>Checks a change to a GPO, given the containers it is linked to.</summary>
    public GuardDenial? CheckGpo(Guid gpo, IReadOnlyList<string> linkedTo, string action)
    {
        if (!Active)
        {
            return null;
        }

        if (_options.ProtectTier0)
        {
            if (Tier0Gpos.Contains(gpo) || _protectedGuids.Contains(gpo))
            {
                return new GuardDenial($"{action} refused by the guard: GPO {{{gpo}}} is a Tier-0 GPO.");
            }

            foreach (var link in linkedTo)
            {
                if (IsDomainRoot(link) || Tier0ContainerReason(link) is not null || ProtectedBelowReason(link) is not null || IsInConfiguration(link))
                {
                    return new GuardDenial($"{action} refused by the guard: GPO {{{gpo}}} is linked to {link} and so applies to Tier-0.");
                }
            }
        }

        if (HasScope)
        {
            foreach (var link in linkedTo)
            {
                if (!InScope(link))
                {
                    return new GuardDenial($"{action} refused by the guard: GPO {{{gpo}}} is linked to {link}, outside the write scope.");
                }
            }
        }

        return null;
    }

    public GuardDenial? CheckCa(string action) =>
        Active && _options.ProtectCa ? new GuardDenial($"{action} refused by the guard: changes to certification authorities are blocked (Guard:ProtectCa).") : null;

    /// <summary>
    /// Checks a DNS write in <paramref name="zone"/>. Records in protected zones are refused. A zone is removed only when it is neither protected
    /// nor the zone of an Active Directory domain (<paramref name="isDomainZone"/>, read by the caller from the forest's crossRefs), so a test or
    /// lab zone, and the rollback of a zone the server created, can be removed.
    /// </summary>
    public GuardDenial? CheckDnsZone(string? zone, bool removesZone, string action, bool isDomainZone = false)
    {
        if (!Active)
        {
            return null;
        }

        if (string.IsNullOrWhiteSpace(zone))
        {
            return new GuardDenial($"{action} refused by the guard: the DNS zone is unknown.");
        }

        zone = zone.Trim();

        if (IsProtectedZone(zone))
        {
            return new GuardDenial($"{action} refused by the guard: DNS zone {zone} is protected.");
        }

        if (removesZone && isDomainZone)
        {
            return new GuardDenial($"{action} refused by the guard: {zone} is the DNS zone of an Active Directory domain.");
        }

        return null;
    }

    /// <summary>
    /// Checks a record write (add or remove) at <paramref name="name"/> in <paramref name="zone"/>. Besides the zone rules, in the zone of an
    /// Active Directory domain the records that domain controllers and the DC locator depend on are refused: the zone apex (@), names that start
    /// with an underscore (SRV locator records such as _ldap._tcp), DomainDnsZones and ForestDnsZones, and the host records of domain controllers
    /// (<paramref name="isDomainControllerName"/>, read by the caller).
    /// </summary>
    public GuardDenial? CheckDnsRecord(string? zone, string? name, bool isDomainZone, bool isDomainControllerName, string action)
    {
        var zoneDenial = CheckDnsZone(zone, removesZone: false, action);
        if (zoneDenial is not null || !Active || !_options.ProtectTier0 || !isDomainZone)
        {
            return zoneDenial;
        }

        var relative = RelativeDnsName(zone!, name);
        var labels = relative.Split('.');
        if (relative == "@" || relative.Length == 0 || labels.Any(l => DcLocatorLabels.Contains(l)))
        {
            return new GuardDenial($"{action} refused by the guard: {relative} in {zone} is a record the domain controllers and the DC locator depend on.");
        }

        return isDomainControllerName
            ? new GuardDenial($"{action} refused by the guard: {relative} in {zone} is the host record of a domain controller.")
            : null;
    }

    /// <summary>
    /// Labels of the names a domain controller registers in its domain zone (netlogon.dns: _ldap, _kerberos, _kpasswd, _gc and the _sites,
    /// _msdcs and DomainDnsZones/ForestDnsZones subtrees). Other underscore names, such as an application's own SRV record, stay writable.
    /// </summary>
    private static readonly HashSet<string> DcLocatorLabels = new(StringComparer.OrdinalIgnoreCase)
    {
        "_ldap", "_kerberos", "_kpasswd", "_gc", "_sites", "_msdcs", "DomainDnsZones", "ForestDnsZones",
    };

    /// <summary>
    /// The reverse lookup zone name Add-DnsServerPrimaryZone -NetworkId creates for an IPv4 network ("10.1.2.0/24" -> "2.1.10.in-addr.arpa"),
    /// or null when it cannot be derived (IPv6 or an unusual prefix).
    /// </summary>
    public static string? ReverseZoneName(string? networkId)
    {
        if (string.IsNullOrWhiteSpace(networkId) || networkId.Split('/') is not [var address, var prefixText]
            || !int.TryParse(prefixText, out var prefix) || prefix is not (8 or 16 or 24)
            || !System.Net.IPAddress.TryParse(address, out var ip) || ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
        {
            return null;
        }

        var octets = ip.GetAddressBytes().Take(prefix / 8).Reverse().Select(b => b.ToString(System.Globalization.CultureInfo.InvariantCulture));
        return string.Join('.', octets) + ".in-addr.arpa";
    }

    /// <summary>The record name relative to <paramref name="zone"/>: "@" for the apex, without the zone suffix and trailing dot.</summary>
    public static string RelativeDnsName(string zone, string? name)
    {
        var z = zone.TrimEnd('.');
        var n = (name ?? "@").Trim().TrimEnd('.');
        if (n.Length == 0 || n == "@" || n.Equals(z, StringComparison.OrdinalIgnoreCase))
        {
            return "@";
        }

        return n.EndsWith("." + z, StringComparison.OrdinalIgnoreCase) ? n[..^(z.Length + 1)] : n;
    }

    private bool IsProtectedZone(string zone)
    {
        foreach (var pattern in _options.ProtectedDnsZones)
        {
            var match = pattern.EndsWith('*')
                ? zone.StartsWith(pattern[..^1], StringComparison.OrdinalIgnoreCase)
                : string.Equals(zone.TrimEnd('.'), pattern.TrimEnd('.'), StringComparison.OrdinalIgnoreCase);
            if (match)
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Why <paramref name="target"/> is Tier-0, or null.</summary>
    public string? Tier0Reason(GuardTarget target)
    {
        if (target.ObjectGuid is { } g && _protectedGuids.Contains(g))
        {
            return "listed in Guard:ProtectedObjects";
        }

        if (target.SamAccountName is { } sam && (_protectedNames.Contains(sam) || _protectedGroups.Contains(sam)))
        {
            return "listed in the guard configuration";
        }

        if (target.AdminCount == 1)
        {
            return "adminCount=1, protected by AdminSDHolder";
        }

        if (target.ObjectSid is { } sid && IsTier0Sid(sid))
        {
            return $"privileged group {sid}";
        }

        if (target.SamAccountName is { } name && string.Equals(name, "krbtgt", StringComparison.OrdinalIgnoreCase))
        {
            return "krbtgt account";
        }

        if (target.ObjectSid is { } s2 && s2.EndsWith("-502", StringComparison.Ordinal))
        {
            return "krbtgt account";
        }

        if (target.ObjectSid is { } s3 && s3.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase) && s3.EndsWith("-500", StringComparison.Ordinal))
        {
            return "built-in Administrator account";
        }

        if (target.PrimaryGroupId is { } pgid && Tier0DomainRids.Contains((int)pgid))
        {
            return $"primary group RID {target.PrimaryGroupId}";
        }

        if (target.Tier0GroupsInChain is { Count: > 0 } groups)
        {
            return $"member of {string.Join(", ", groups)}";
        }

        if (IsDomainRoot(target.DistinguishedName))
        {
            return "domain root";
        }

        return Tier0ContainerReason(target.DistinguishedName);
    }

    /// <summary>True for a privileged well-known SID: one of <see cref="Tier0BuiltinSids"/> or a domain SID ending in a RID of <see cref="Tier0DomainRids"/>.</summary>
    public static bool IsTier0Sid(string sid)
    {
        if (Tier0BuiltinSids.Contains(sid))
        {
            return true;
        }

        if (!sid.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var dash = sid.LastIndexOf('-');
        return dash > 0 && int.TryParse(sid.AsSpan(dash + 1), out var rid) && Tier0DomainRids.Contains(rid);
    }

    /// <summary>Is <paramref name="name"/> one of the extra groups in <see cref="GuardOptions.ProtectedGroups"/>?</summary>
    public bool IsProtectedGroupName(string? name) =>
        name is not null && _protectedGroups.Contains(name);

    private string? Tier0ContainerReason(string dn)
    {
        var rdns = Rdns(dn);
        var domainStart = DomainStart(rdns);
        if (domainStart < 0)
        {
            return null;
        }

        // Path from the domain root downwards: the RDN directly below the domain components first.
        for (var i = domainStart - 1; i >= 0; i--)
        {
            var below = rdns[i];
            var depth = domainStart - i;
            if (depth == 1 && below.Equals("OU=Domain Controllers", StringComparison.OrdinalIgnoreCase))
            {
                return "Domain Controllers OU";
            }

            if (depth == 2 && below.Equals("CN=AdminSDHolder", StringComparison.OrdinalIgnoreCase)
                && rdns[i + 1].Equals("CN=System", StringComparison.OrdinalIgnoreCase))
            {
                return "AdminSDHolder";
            }

            // The Builtin container itself; its privileged groups are caught by their SIDs, the others (Remote Desktop Users ...) stay manageable.
            if (depth == 1 && i == 0 && below.Equals("CN=Builtin", StringComparison.OrdinalIgnoreCase))
            {
                return "Builtin container";
            }
        }

        // CN=System holds domain-wide security objects (AdminSDHolder, policies, trusts, DPAPI keys). Group Policy containers are judged as their
        // GPO before this is reached; the Password Settings Container stays writable for fine-grained password policies.
        if (domainStart >= 1 && rdns[domainStart - 1].Equals("CN=System", StringComparison.OrdinalIgnoreCase)
            && !(domainStart >= 2 && rdns[domainStart - 2].Equals("CN=Password Settings Container", StringComparison.OrdinalIgnoreCase)))
        {
            return "System container";
        }

        foreach (var p in _protectedDns)
        {
            if (IsUnder(rdns, p))
            {
                return "listed in Guard:ProtectedObjects";
            }
        }

        return null;
    }

    /// <summary>
    /// A reason when an object listed in Guard:ProtectedObjects lies below <paramref name="dn"/>: links, moves, deletions and ACL changes on an
    /// ancestor reach the protected object too.
    /// </summary>
    public string? ProtectedBelowReason(string dn)
    {
        var rdns = Rdns(dn);
        return _protectedDns.Any(p => p.Length > rdns.Length && IsUnder(p, rdns)) ? "contains an object listed in Guard:ProtectedObjects" : null;
    }

    private GuardDenial? CheckPartition(string dn, string action) =>
        !_options.AllowConfigurationPartitionWrites && IsInConfiguration(dn)
            ? new GuardDenial($"{action} refused by the guard: {dn} is in the configuration or schema partition (Guard:AllowConfigurationPartitionWrites).")
            : null;

    private GuardDenial? CheckScope(string dn, string action) =>
        HasScope && !InScope(dn)
            ? new GuardDenial($"{action} refused by the guard: {dn} is outside the write scope ({string.Join("; ", _options.WriteScope)}).")
            : null;

    private bool InScope(string dn)
    {
        var rdns = Rdns(dn);
        return _scope.Any(s => IsUnder(rdns, s));
    }

    /// <summary>The GPO GUID when <paramref name="dn"/> is a Group Policy container or lies below one (CN={GUID},CN=Policies,CN=System,...).</summary>
    public static Guid? GpoOf(string dn)
    {
        var rdns = Rdns(dn);
        var domainStart = DomainStart(rdns);
        if (domainStart < 3
            || !rdns[domainStart - 1].Equals("CN=System", StringComparison.OrdinalIgnoreCase)
            || !rdns[domainStart - 2].Equals("CN=Policies", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var cn = rdns[domainStart - 3];
        return cn.StartsWith("CN=", StringComparison.OrdinalIgnoreCase) && Guid.TryParse(cn[3..], out var g) ? g : null;
    }

    /// <summary>The domain part (the trailing DC= components) of a DN, or null.</summary>
    public static string? DomainOf(string dn)
    {
        var rdns = Rdns(dn);
        var domainStart = DomainStart(rdns);
        return domainStart < 0 ? null : string.Join(",", rdns[domainStart..]);
    }

    public static bool IsDomainRoot(string dn)
    {
        var rdns = Rdns(dn);
        return rdns.Length > 0 && rdns.All(r => r.StartsWith("DC=", StringComparison.OrdinalIgnoreCase));
    }

    public static bool IsInConfiguration(string dn)
    {
        var rdns = Rdns(dn);
        var domainStart = DomainStart(rdns);
        return domainStart > 0 && rdns[domainStart - 1].Equals("CN=Configuration", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>True when <paramref name="dn"/> equals <paramref name="ancestor"/> or lies below it.</summary>
    public static bool IsUnder(string dn, string ancestor) => IsUnder(Rdns(dn), Rdns(ancestor));

    private static bool IsUnder(string[] dn, string[] ancestor)
    {
        if (ancestor.Length == 0 || ancestor.Length > dn.Length)
        {
            return false;
        }

        var offset = dn.Length - ancestor.Length;
        for (var i = 0; i < ancestor.Length; i++)
        {
            if (!dn[offset + i].Equals(ancestor[i], StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>Index of the first DC= component that starts the trailing run of DC= components, or -1.</summary>
    private static int DomainStart(string[] rdns)
    {
        var i = rdns.Length;
        while (i > 0 && rdns[i - 1].StartsWith("DC=", StringComparison.OrdinalIgnoreCase))
        {
            i--;
        }

        return i == rdns.Length ? -1 : i;
    }

    /// <summary>Splits a DN into normalized RDNs (escapes kept, spaces around '=' and ',' removed).</summary>
    public static string[] Rdns(string dn)
    {
        var parts = new List<string>();
        var sb = new StringBuilder();
        for (var i = 0; i < dn.Length; i++)
        {
            var c = dn[i];
            if (c == '\\' && i + 1 < dn.Length)
            {
                sb.Append(c).Append(dn[++i]);
                continue;
            }

            if (c == ',' || c == ';')
            {
                parts.Add(Normalize(sb.ToString()));
                sb.Clear();
                continue;
            }

            sb.Append(c);
        }

        if (sb.Length > 0)
        {
            parts.Add(Normalize(sb.ToString()));
        }

        return parts.Where(p => p.Length > 0).ToArray();

        static string Normalize(string rdn)
        {
            var eq = rdn.IndexOf('=');
            return eq < 0 ? TrimValue(rdn) : rdn[..eq].Trim() + "=" + TrimValue(rdn[(eq + 1)..]);
        }

        // Trailing spaces are dropped unless the last one is escaped ("\ "), which is part of the value.
        static string TrimValue(string value)
        {
            var v = value.TrimStart();
            var end = v.Length;
            while (end > 0 && v[end - 1] == ' ' && !(end >= 2 && v[end - 2] == '\\'))
            {
                end--;
            }

            return v[..end];
        }
    }
}
