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
        // Used for Remove-DnsServerResourceRecord -InputObject: the zone is on the target command.
        await CheckAsync(target, cancellationToken).ConfigureAwait(false);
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
                return _policy.CheckDnsZone(c.GetParameter("Name") as string, removesZone: false, action);
            case AdCmdlets.RemoveDnsServerZone:
                {
                    var zone = c.GetParameter("Name") as string;
                    var isDomainZone = zone is not null && await _inspector.IsDomainZoneAsync(zone, c.GetParameter("ComputerName") as string ?? server, ct).ConfigureAwait(false);
                    return _policy.CheckDnsZone(zone, removesZone: true, action, isDomainZone);
                }
            case AdCmdlets.AddDnsServerResourceRecord:
            case AdCmdlets.RemoveDnsServerResourceRecord:
                return _policy.CheckDnsZone(c.GetParameter("ZoneName") as string, removesZone: false, action);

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
                    var target = c.GetParameter("Target") as string;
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
                {
                    var source = await ObjectAsync(c, server, deleted: false, action, ct).ConfigureAwait(false);
                    return source ?? (c.GetParameter("TargetPath") is string to ? _policy.CheckContainer(to, action) : null);
                }

            case AdCmdlets.RestoreADObject:
                {
                    if (c.GetParameter("TargetPath") is string to)
                    {
                        var container = _policy.CheckContainer(to, action);
                        if (container is not null)
                        {
                            return container;
                        }
                    }

                    return await ObjectAsync(c, server, deleted: true, action, ct).ConfigureAwait(false);
                }

            case AdCmdlets.NewADUser:
            case AdCmdlets.NewADGroup:
            case AdCmdlets.NewADOrganizationalUnit:
            case AdCmdlets.NewADObject:
            case AdCmdlets.NewADComputer:
            case AdCmdlets.NewADServiceAccount:
            case AdCmdlets.NewADFineGrainedPasswordPolicy:
                {
                    if (c.GetParameter("Path") is string path)
                    {
                        return _policy.CheckContainer(path, action);
                    }

                    // No -Path: the cmdlet uses the default container (Users, Computers, Managed Service Accounts, Password Settings Container).
                    return _policy.HasScope
                        ? new GuardDenial($"{action} refused by the guard: no container was given, so the write scope cannot be checked.")
                        : null;
                }

            default:
                if (c.GetParameter("Identity") is not null)
                {
                    return await ObjectAsync(c, server, deleted: false, action, ct).ConfigureAwait(false);
                }

                // A write the guard does not know: refuse rather than let it through unchecked.
                return new GuardDenial($"{action} refused by the guard: the guard does not know how to check this command.");
        }
    }

    private async Task<GuardDenial?> ObjectAsync(AdCommand c, string? server, bool deleted, string action, CancellationToken ct)
    {
        var identity = c.GetParameter("Identity")
            ?? throw GuardDenied.Create(c.Name, $"{action} refused by the guard: the command names no object.");
        var target = await _inspector.InspectAsync(identity, server, deleted, ct).ConfigureAwait(false);

        // A Group Policy container (or an object below it) is judged as its GPO.
        if (GuardPolicy.GpoOf(target.DistinguishedName) is { } gpo)
        {
            return await GpoAsync(gpo, GuardPolicy.DomainOf(target.DistinguishedName), server, action, ct).ConfigureAwait(false);
        }

        return _policy.CheckObject(target, action);
    }

    private async Task<GuardDenial?> GpoAsync(Guid? gpo, string? domainDn, string? server, string action, CancellationToken ct)
    {
        if (gpo is not { } id)
        {
            return new GuardDenial($"{action} refused by the guard: the GPO could not be determined.");
        }

        var links = await _inspector.GpoLinksAsync(id, domainDn, server, ct).ConfigureAwait(false);
        return _policy.CheckGpo(id, links, action);
    }

    private static Guid? AsGuid(object? value) => value switch
    {
        Guid g => g,
        string s when Guid.TryParse(s.Trim('{', '}'), out var g) => g,
        _ => null,
    };
}
