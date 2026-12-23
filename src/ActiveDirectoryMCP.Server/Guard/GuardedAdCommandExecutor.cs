using ActiveDirectoryMCP.Core.Execution;
using ActiveDirectoryMCP.Core.Guard;

namespace ActiveDirectoryMCP.Server.Guard;

/// <summary>The error raised when the guard refuses a write: access denied, so tools report it like an AD permission error.</summary>
public static class GuardDenied
{
    public const string Marker = "refused by the guard";

    public static AdCommandException Create(string command, string reason) =>
        new(AdErrorKind.AccessDenied, command, reason + " Change the guard configuration (config.json, section ActiveDirectoryMCP:Guard) to allow it.");
}

/// <summary>
/// Decorates the PowerShell executor (fork extension): read commands pass, every write command is checked against <see cref="GuardPolicy"/>
/// before it reaches the inner executor. Nothing is written when the guard refuses.
/// </summary>
public sealed class GuardedAdCommandExecutor : IAdCommandExecutor
{
    private readonly IAdCommandExecutor _inner;
    private readonly GuardPolicy _policy;
    private readonly GuardInspector _inspector;

    public GuardedAdCommandExecutor(IAdCommandExecutor inner, GuardPolicy policy, GuardInspector inspector)
    {
        _inner = inner;
        _policy = policy;
        _inspector = inspector;
    }

    public async Task<IReadOnlyList<AdRecord>> InvokeAsync(AdCommand command, CancellationToken cancellationToken)
    {
        await CheckAsync(command, cancellationToken).ConfigureAwait(false);
        return await _inner.InvokeAsync(command, cancellationToken).ConfigureAwait(false);
    }

    public async Task<ForEachResult> InvokeForEachAsync(AdCommand source, Func<AdRecord, bool> select, AdCommand target, string objectParameter, CancellationToken cancellationToken)
    {
        // Used for Remove-DnsServerResourceRecord -InputObject: the zone is on the target command, the record name on the source query.
        if (_policy.Active && !IsRead(source))
        {
            throw GuardDenied.Create(source.Name, $"{source.Name} refused by the guard: the source of a per-object command must be a Get- query.");
        }

        if (_policy.Active && !IsRead(target))
        {
            var denial = target.Name == AdCmdlets.RemoveDnsServerResourceRecord
                ? await DnsRecordAsync(target, source.GetParameter("Name") as string, cancellationToken).ConfigureAwait(false)
                : await DecideAsync(target, cancellationToken).ConfigureAwait(false);
            if (denial is not null)
            {
                throw GuardDenied.Create(target.Name, denial.Reason);
            }
        }

        return await _inner.InvokeForEachAsync(source, select, target, objectParameter, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Throws an access-denied <see cref="AdCommandException"/> when the guard refuses <paramref name="command"/>.</summary>
    public async Task CheckAsync(AdCommand command, CancellationToken ct)
    {
        if (!_policy.Active || IsRead(command))
        {
            return;
        }

        var denial = await DecideAsync(command, ct).ConfigureAwait(false);
        if (denial is not null)
        {
            throw GuardDenied.Create(command.Name, denial.Reason);
        }
    }

    /// <summary>
    /// A command passes unchecked only when it is not marked as a write and its cmdlet is a Get- cmdlet. A write cmdlet that a future upstream
    /// change forgets to mark with <see cref="AdCommand.Writes"/> is still checked, instead of slipping past the guard.
    /// </summary>
    internal static bool IsRead(AdCommand command) =>
        command.IsReadOnly && command.Name.StartsWith("Get-", StringComparison.OrdinalIgnoreCase);

    private async Task<GuardDenial?> DecideAsync(AdCommand c, CancellationToken ct)
    {
        var server = c.GetParameter("Server") as string;
        var action = c.Name;
        switch (c.Name)
        {
            case AdCmdlets.InvokeCimMethod:
                // The only write through CIM is the CA service restart.
                return _policy.CheckCa(action);

            case AdCmdlets.AddDnsServerPrimaryZone:
                // A reverse zone may be given by its network only; the zone name is derived from it.
                return _policy.CheckDnsZone(
                    c.GetParameter("Name") as string ?? GuardPolicy.ReverseZoneName(c.GetParameter("NetworkId") as string), removesZone: false, action);
            case AdCmdlets.RemoveDnsServerZone:
                {
                    var zone = c.GetParameter("Name") as string;
                    var isDomainZone = zone is not null && await _inspector.IsDomainZoneAsync(zone, c.GetParameter("ComputerName") as string ?? server, ct).ConfigureAwait(false);
                    return _policy.CheckDnsZone(zone, removesZone: true, action, isDomainZone);
                }
            case AdCmdlets.AddDnsServerResourceRecord:
            case AdCmdlets.RemoveDnsServerResourceRecord:
                return await DnsRecordAsync(c, c.GetParameter("Name") as string, ct).ConfigureAwait(false);

            case AdCmdlets.NewGPO:
            case AdCmdlets.BackupGPO:
            case AdCmdlets.CopyGPO:
                // A new GPO applies nowhere until it is linked; a backup only writes files; a copy creates a new, unlinked GPO.
                return null;

            case AdCmdlets.NewGPLink:
            case AdCmdlets.SetGPLink:
            case AdCmdlets.RemoveGPLink:
            case AdCmdlets.SetGPInheritance:
                {
                    var target = await _inspector.CanonicalDnAsync(c.GetParameter("Target"), server, ct).ConfigureAwait(false);
                    if (target is null)
                    {
                        return new GuardDenial($"{action} refused by the guard: the link target is unknown.");
                    }

                    var link = _policy.CheckLinkTarget(target, action);
                    if (link is not null || c.Name == AdCmdlets.SetGPInheritance)
                    {
                        return link;
                    }

                    return await GpoAsync(AsGuid(c.GetParameter("Guid")), GuardPolicy.DomainOf(target), server, action, ct).ConfigureAwait(false);
                }

            case AdCmdlets.RemoveGPO:
            case AdCmdlets.RenameGPO:
            case AdCmdlets.SetGPPermission:
            case AdCmdlets.SetGPRegistryValue:
            case AdCmdlets.RemoveGPRegistryValue:
                return await GpoAsync(AsGuid(c.GetParameter("Guid")), null, server, action, ct).ConfigureAwait(false);

            case AdCmdlets.ImportGPO:
                return await GpoAsync(AsGuid(c.GetParameter("TargetGuid")), null, server, action, ct).ConfigureAwait(false);

            case AdCmdlets.RestoreGPO:
                return await GpoAsync(GuardInspector.GpoOfBackup(c.GetParameter("Path") as string, c.GetParameter("BackupId")), null, server, action, ct).ConfigureAwait(false);

            case AdCmdlets.MoveADObject:
            case AdCmdlets.RenameADObject:
            case AdCmdlets.RemoveADObject:
                {
                    // Moving, renaming or deleting a container reaches everything below it.
                    var source = await ObjectAsync(c, server, deleted: false, action, ct, checkSubtree: true).ConfigureAwait(false);
                    if (source is not null || c.Name != AdCmdlets.MoveADObject)
                    {
                        return source;
                    }

                    var to = await _inspector.CanonicalDnAsync(c.GetParameter("TargetPath"), server, ct).ConfigureAwait(false);
                    return to is null
                        ? new GuardDenial($"{action} refused by the guard: the destination is unknown.")
                        : _policy.CheckContainer(to, action);
                }

            case AdCmdlets.RestoreADObject:
                {
                    var rawTo = c.GetParameter("TargetPath");
                    var to = rawTo is null ? null : await _inspector.CanonicalDnAsync(rawTo, server, ct).ConfigureAwait(false);
                    if (rawTo is not null && to is null)
                    {
                        return new GuardDenial($"{action} refused by the guard: the destination is unknown.");
                    }

                    if (to is not null && _policy.CheckContainer(to, action) is { } container)
                    {
                        return container;
                    }

                    return await ObjectAsync(c, server, deleted: true, action, ct, restoreTo: to).ConfigureAwait(false);
                }

            case AdCmdlets.NewADUser:
            case AdCmdlets.NewADGroup:
            case AdCmdlets.NewADOrganizationalUnit:
            case AdCmdlets.NewADObject:
            case AdCmdlets.NewADComputer:
            case AdCmdlets.NewADServiceAccount:
            case AdCmdlets.NewADFineGrainedPasswordPolicy:
                {
                    if (c.GetParameter("Path") is { } rawPath)
                    {
                        var path = await _inspector.CanonicalDnAsync(rawPath, server, ct).ConfigureAwait(false);
                        return path is null
                            ? new GuardDenial($"{action} refused by the guard: the container is unknown.")
                            : _policy.CheckContainer(path, action);
                    }

                    // No -Path: the cmdlet uses the default container (Users, Computers, Managed Service Accounts, Password Settings Container).
                    return _policy.HasScope
                        ? new GuardDenial($"{action} refused by the guard: no container was given, so the write scope cannot be checked.")
                        : null;
                }

            case AdCmdlets.SetADObject:
            case AdCmdlets.SetADUser:
            case AdCmdlets.EnableADAccount:
            case AdCmdlets.DisableADAccount:
            case AdCmdlets.UnlockADAccount:
            case AdCmdlets.SetADAccountExpiration:
            case AdCmdlets.ClearADAccountExpiration:
            case AdCmdlets.SetADAccountPassword:
                // Cmdlets that change only the object named by -Identity.
                return await ObjectAsync(c, server, deleted: false, action, ct).ConfigureAwait(false);

            default:
                // A write the guard does not know (for example a cmdlet with a second target such as -MemberOf): refuse rather than let it through unchecked.
                return new GuardDenial($"{action} refused by the guard: the guard does not know how to check this command.");
        }
    }

    private async Task<GuardDenial?> DnsRecordAsync(AdCommand c, string? name, CancellationToken ct)
    {
        var zone = c.GetParameter("ZoneName") as string;
        var zoneDenial = _policy.CheckDnsZone(zone, removesZone: false, c.Name);
        if (zoneDenial is not null || zone is null || !_policy.Options.ProtectTier0)
        {
            return zoneDenial;
        }

        var dnsServer = c.GetParameter("ComputerName") as string ?? c.GetParameter("Server") as string;
        var isDomainZone = await _inspector.IsDomainZoneAsync(zone, dnsServer, ct).ConfigureAwait(false);
        var relative = GuardPolicy.RelativeDnsName(zone, name);
        var isDc = isDomainZone && relative != "@" && !relative.Contains('_', StringComparison.Ordinal)
            // The zone of a domain is the domain's DNS name: AD is asked there, not on the DNS server (which need not be a DC).
            && await _inspector.IsDomainControllerHostAsync($"{relative}.{zone.TrimEnd('.')}", zone, zone.TrimEnd('.'), ct).ConfigureAwait(false);
        return _policy.CheckDnsRecord(zone, name, isDomainZone, isDc, c.Name);
    }

    private async Task<GuardDenial?> ObjectAsync(AdCommand c, string? server, bool deleted, string action, CancellationToken ct, bool checkSubtree = false, string? restoreTo = null)
    {
        var identity = c.GetParameter("Identity")
            ?? throw GuardDenied.Create(c.Name, $"{action} refused by the guard: the command names no object.");
        var target = await _inspector.InspectAsync(identity, server, deleted, ct, restoreTo).ConfigureAwait(false);

        // A Group Policy container (or an object below it) is judged as its GPO.
        if (GuardPolicy.GpoOf(target.DistinguishedName) is { } gpo)
        {
            return await GpoAsync(gpo, GuardPolicy.DomainOf(target.DistinguishedName), server, action, ct).ConfigureAwait(false);
        }

        if (_policy.CheckObject(target, action) is { } denial)
        {
            return denial;
        }

        if (!checkSubtree || !_policy.Options.ProtectTier0)
        {
            return null;
        }

        if (_policy.ProtectedBelowReason(target.DistinguishedName) is { } below)
        {
            return new GuardDenial($"{action} refused by the guard: {target.DistinguishedName} {below}.");
        }

        return await _inspector.Tier0BelowAsync(target.DistinguishedName, server, ct).ConfigureAwait(false) is { } tier0
            ? new GuardDenial($"{action} refused by the guard: {target.DistinguishedName} contains the Tier-0 object {tier0}.")
            : null;
    }

    private async Task<GuardDenial?> GpoAsync(Guid? gpo, string? domainDn, string? server, string action, CancellationToken ct)
    {
        if (gpo is not { } id)
        {
            return new GuardDenial($"{action} refused by the guard: the GPO could not be determined.");
        }

        // A Tier-0 GPO by its GUID is refused without reading its links.
        return _policy.CheckGpo(id, [], action)
            ?? _policy.CheckGpo(id, await _inspector.GpoLinksAsync(id, domainDn, server, ct).ConfigureAwait(false), action);
    }

    private static Guid? AsGuid(object? value) => value switch
    {
        Guid g => g,
        string s when Guid.TryParse(s.Trim('{', '}'), out var g) => g,
        _ => null,
    };
}
