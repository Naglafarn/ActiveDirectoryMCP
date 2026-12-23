using ActiveDirectoryMCP.Core.Execution;
using ActiveDirectoryMCP.Core.Gpo;
using ActiveDirectoryMCP.Core.Guard;
using ActiveDirectoryMCP.Core.Pki;
using ActiveDirectoryMCP.Core.Security;
using ActiveDirectoryMCP.Server.Edit;

namespace ActiveDirectoryMCP.Server.Guard;

/// <summary>Security descriptor writes (ACL, owner, SACL) go through the guard like any other write to the object (fork extension).</summary>
public sealed class GuardedSecurityDescriptorAccess(ISecurityDescriptorAccess inner, GuardPolicy policy, GuardInspector inspector) : ISecurityDescriptorAccess
{
    public Task<byte[]> ReadAsync(string server, Guid objectGuid, SdParts parts, CancellationToken cancellationToken) =>
        inner.ReadAsync(server, objectGuid, parts, cancellationToken);

    public async Task WriteAsync(string server, Guid objectGuid, byte[] securityDescriptor, SdParts parts, CancellationToken cancellationToken)
    {
        if (policy.Active)
        {
            const string action = "Security descriptor write";
            var target = await inspector.InspectAsync(objectGuid, server, deleted: false, cancellationToken).ConfigureAwait(false);
            GuardDenial? denial;
            if (GuardPolicy.GpoOf(target.DistinguishedName) is { } gpo)
            {
                denial = policy.CheckGpo(gpo, [], action)
                    ?? policy.CheckGpo(gpo, await inspector.GpoLinksAsync(gpo, GuardPolicy.DomainOf(target.DistinguishedName), server, cancellationToken).ConfigureAwait(false), action);
            }
            else
            {
                // An ACL change on an ancestor is inherited by a protected object below it.
                denial = policy.CheckObject(target, action)
                    ?? (policy.Options.ProtectTier0 && policy.ProtectedBelowReason(target.DistinguishedName) is { } below
                        ? new GuardDenial($"{action} refused by the guard: {target.DistinguishedName} {below}.")
                        : null);
                if (denial is null && policy.Options.ProtectTier0
                    && await inspector.Tier0BelowAsync(target.DistinguishedName, server, cancellationToken, domainControllersOnly: true).ConfigureAwait(false) is { } tier0
                    && !string.Equals(tier0, target.DistinguishedName, StringComparison.OrdinalIgnoreCase))
                {
                    denial = new GuardDenial($"{action} refused by the guard: {target.DistinguishedName} contains the domain controller {tier0}, which inherits the change.");
                }
            }

            if (denial is not null)
            {
                throw GuardDenied.Create("LDAP nTSecurityDescriptor", denial.Reason);
            }
        }

        await inner.WriteAsync(server, objectGuid, securityDescriptor, parts, cancellationToken).ConfigureAwait(false);
    }
}

/// <summary>GPO files in SYSVOL (security settings, audit policy, preferences) are checked as changes to their GPO (fork extension).</summary>
public sealed class GuardedGpoFiles(IGpoFiles inner, GuardPolicy policy, GuardInspector inspector) : IGpoFiles
{
    public Task<string?> ReadTextAsync(string server, string domain, Guid gpo, string relativePath, CancellationToken cancellationToken) =>
        inner.ReadTextAsync(server, domain, gpo, relativePath, cancellationToken);

    public async Task WriteTextAsync(string server, string domain, Guid gpo, string relativePath, string text, System.Text.Encoding encoding, CancellationToken cancellationToken)
    {
        await CheckAsync(server, DomainDn(domain), gpo, cancellationToken).ConfigureAwait(false);
        await inner.WriteTextAsync(server, domain, gpo, relativePath, text, encoding, cancellationToken).ConfigureAwait(false);
    }

    public async Task DeleteAsync(string server, string domain, Guid gpo, string relativePath, CancellationToken cancellationToken)
    {
        await CheckAsync(server, DomainDn(domain), gpo, cancellationToken).ConfigureAwait(false);
        await inner.DeleteAsync(server, domain, gpo, relativePath, cancellationToken).ConfigureAwait(false);
    }

    public async Task SaveAsync(string server, string domainDistinguishedName, Guid gpo, bool machine, bool add, Guid extension, Guid snapin, CancellationToken cancellationToken)
    {
        await CheckAsync(server, domainDistinguishedName, gpo, cancellationToken).ConfigureAwait(false);
        await inner.SaveAsync(server, domainDistinguishedName, gpo, machine, add, extension, snapin, cancellationToken).ConfigureAwait(false);
    }

    private async Task CheckAsync(string server, string domainDn, Guid gpo, CancellationToken ct)
    {
        if (!policy.Active)
        {
            return;
        }

        const string action = "GPO settings write";
        var denial = policy.CheckGpo(gpo, [], action)
            ?? policy.CheckGpo(gpo, await inspector.GpoLinksAsync(gpo, domainDn, server, ct).ConfigureAwait(false), action);
        if (denial is not null)
        {
            throw GuardDenied.Create("SYSVOL", denial.Reason);
        }
    }

    /// <summary>corp.example -> DC=corp,DC=example</summary>
    internal static string DomainDn(string dnsName)
    {
        if (string.IsNullOrWhiteSpace(dnsName))
        {
            throw GuardDenied.Create("SYSVOL", "GPO settings write refused by the guard: the domain is unknown.");
        }

        return dnsName.Contains('=')
            ? dnsName.Trim()
            : string.Join(",", dnsName.Trim().TrimEnd('.').Split('.', StringSplitOptions.RemoveEmptyEntries).Select(p => "DC=" + p));
    }
}

/// <summary>CA reads pass; every CA change is refused while Guard:ProtectCa is on (fork extension).</summary>
public sealed class GuardedCaAdministration(ICaAdministration inner, GuardPolicy policy) : ICaAdministration
{
    public Task<CaViewResult> QueryAsync(string config, IReadOnlyList<string> columns, IReadOnlyList<CaRestriction> restrictions, int maxRows, CancellationToken ct) =>
        inner.QueryAsync(config, columns, restrictions, maxRows, ct);

    public Task<object?> GetConfigEntryAsync(string config, string node, string entry, CancellationToken ct) => inner.GetConfigEntryAsync(config, node, entry, ct);

    public Task<object?> GetCaPropertyAsync(string config, int propertyId, int index, int propertyType, CancellationToken ct) =>
        inner.GetCaPropertyAsync(config, propertyId, index, propertyType, ct);

    public Task<int> GetMyRolesAsync(string config, CancellationToken ct) => inner.GetMyRolesAsync(config, ct);

    public Task SetConfigEntryAsync(string config, string node, string entry, object? value, CancellationToken ct)
    {
        Check("CA configuration change");
        return inner.SetConfigEntryAsync(config, node, entry, value, ct);
    }

    public Task RevokeAsync(string config, string serialNumber, int reason, DateTimeOffset? effective, CancellationToken ct)
    {
        Check("Certificate revocation");
        return inner.RevokeAsync(config, serialNumber, reason, effective, ct);
    }

    public Task<int> ResubmitAsync(string config, int requestId, CancellationToken ct)
    {
        Check("Certificate request approval");
        return inner.ResubmitAsync(config, requestId, ct);
    }

    public Task DenyAsync(string config, int requestId, CancellationToken ct)
    {
        Check("Certificate request denial");
        return inner.DenyAsync(config, requestId, ct);
    }

    public Task PublishCrlAsync(string config, bool delta, CancellationToken ct)
    {
        Check("CRL publication");
        return inner.PublishCrlAsync(config, delta, ct);
    }

    private void Check(string action)
    {
        if (policy.CheckCa(action) is { } denial)
        {
            throw GuardDenied.Create("certadm", denial.Reason);
        }
    }
}
