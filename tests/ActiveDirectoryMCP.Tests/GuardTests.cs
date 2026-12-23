using ActiveDirectoryMCP.Core.Execution;
using ActiveDirectoryMCP.Core.Guard;
using ActiveDirectoryMCP.Server.Guard;

namespace ActiveDirectoryMCP.Tests;

public class GuardPolicyTests
{
    private const string Domain = "DC=corp,DC=example";

    private static GuardPolicy Policy(Action<GuardOptions>? configure = null)
    {
        var options = new GuardOptions();
        configure?.Invoke(options);
        return new GuardPolicy(options);
    }

    [Theory]
    [InlineData("S-1-5-21-1-2-3-512", true)]
    [InlineData("S-1-5-21-1-2-3-519", true)]
    [InlineData("S-1-5-21-1-2-3-1105", false)]
    [InlineData("S-1-5-32-544", true)]
    [InlineData("S-1-5-32-551", true)]
    [InlineData("S-1-5-32-545", false)]
    public void Tier0_sids_are_recognized(string sid, bool expected) => Assert.Equal(expected, GuardPolicy.IsTier0Sid(sid));

    [Fact]
    public void Ordinary_user_passes()
    {
        var target = new GuardTarget($"CN=Alice,OU=Sales,{Domain}", SamAccountName: "alice", ObjectSid: "S-1-5-21-1-2-3-1105");
        Assert.Null(Policy().CheckObject(target, "Set-ADUser"));
    }

    [Fact]
    public void AdminCount_user_is_refused()
    {
        var target = new GuardTarget($"CN=Admin,OU=Admins,{Domain}", AdminCount: 1);
        var denial = Policy().CheckObject(target, "Set-ADAccountPassword");
        Assert.NotNull(denial);
        Assert.Contains("adminCount", denial.Reason);
    }

    [Fact]
    public void Nested_member_of_tier0_group_is_refused()
    {
        var target = new GuardTarget($"CN=Bob,OU=IT,{Domain}", Tier0GroupsInChain: ["Domain Admins"]);
        Assert.Contains("Domain Admins", Policy().CheckObject(target, "Disable-ADAccount")!.Reason);
    }

    [Fact]
    public void Domain_controller_by_primary_group_or_ou_is_refused()
    {
        Assert.NotNull(Policy().CheckObject(new GuardTarget($"CN=SRV1,OU=Servers,{Domain}", PrimaryGroupId: 516), "Set-ADObject"));
        Assert.NotNull(Policy().CheckObject(new GuardTarget($"CN=DC1,OU=Domain Controllers,{Domain}"), "Set-ADObject"));
        Assert.NotNull(Policy().CheckContainer($"OU=Domain Controllers,{Domain}", "New-ADComputer"));
    }

    [Fact]
    public void Krbtgt_and_adminsdholder_are_refused()
    {
        Assert.NotNull(Policy().CheckObject(new GuardTarget($"CN=krbtgt,CN=Users,{Domain}", SamAccountName: "krbtgt"), "Set-ADUser"));
        Assert.NotNull(Policy().CheckObject(new GuardTarget($"CN=AdminSDHolder,CN=System,{Domain}"), "Set-ADObject"));
    }

    [Fact]
    public void DnsAdmins_is_protected_by_default()
    {
        Assert.NotNull(Policy().CheckObject(new GuardTarget($"CN=DnsAdmins,CN=Users,{Domain}", SamAccountName: "DnsAdmins"), "Set-ADObject"));
    }

    [Fact]
    public void Configuration_partition_is_refused_unless_allowed()
    {
        var template = "CN=WebServer,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration," + Domain;
        Assert.NotNull(Policy().CheckObject(new GuardTarget(template), "Set-ADObject"));
        Assert.Null(Policy(o => o.AllowConfigurationPartitionWrites = true).CheckObject(new GuardTarget(template), "Set-ADObject"));
    }

    [Fact]
    public void Write_scope_limits_objects_and_containers()
    {
        var policy = Policy(o => o.WriteScope = [$"OU=Lab, {Domain}"]);
        Assert.Null(policy.CheckObject(new GuardTarget($"CN=Alice,OU=Users,OU=Lab,{Domain}"), "Set-ADUser"));
        Assert.Null(policy.CheckContainer($"ou=lab,dc=corp,dc=example", "New-ADUser"));
        Assert.Contains("outside the write scope", policy.CheckObject(new GuardTarget($"CN=Alice,OU=Sales,{Domain}"), "Set-ADUser")!.Reason);
        Assert.NotNull(policy.CheckContainer($"OU=Sales,{Domain}", "New-ADUser"));
    }

    [Fact]
    public void Scope_compares_whole_rdns_not_text_suffixes()
    {
        var policy = Policy(o => o.WriteScope = [$"OU=Lab,{Domain}"]);
        Assert.NotNull(policy.CheckObject(new GuardTarget($"CN=X,OU=NotLab,{Domain}"), "Set-ADObject"));
        Assert.NotNull(policy.CheckObject(new GuardTarget(@"CN=X\,OU=Lab,OU=Other," + Domain), "Set-ADObject"));
    }

    [Fact]
    public void Gpo_links_decide_tier0_and_scope()
    {
        var gpo = Guid.NewGuid();
        var policy = Policy(o => o.WriteScope = [$"OU=Lab,{Domain}"]);
        Assert.Null(policy.CheckGpo(gpo, [], "Set-GPRegistryValue"));
        Assert.Null(policy.CheckGpo(gpo, [$"OU=Clients,OU=Lab,{Domain}"], "Set-GPRegistryValue"));
        Assert.NotNull(policy.CheckGpo(gpo, [Domain], "Set-GPRegistryValue"));
        Assert.NotNull(policy.CheckGpo(gpo, [$"OU=Domain Controllers,{Domain}"], "Set-GPRegistryValue"));
        Assert.NotNull(policy.CheckGpo(gpo, [$"OU=Sales,{Domain}"], "Set-GPRegistryValue"));
        Assert.NotNull(policy.CheckGpo(GuardPolicy.Tier0Gpos.First(), [], "Set-GPRegistryValue"));
    }

    [Fact]
    public void Links_on_domain_root_and_sites_are_refused()
    {
        Assert.NotNull(Policy().CheckLinkTarget(Domain, "New-GPLink"));
        Assert.NotNull(Policy().CheckLinkTarget("CN=Default-First-Site-Name,CN=Sites,CN=Configuration," + Domain, "New-GPLink"));
        Assert.Null(Policy().CheckLinkTarget($"OU=Clients,{Domain}", "New-GPLink"));
    }

    [Fact]
    public void Gpc_objects_map_to_their_gpo()
    {
        var gpo = Guid.Parse("31B2F340-016D-11D2-945F-00C04FB984F9");
        Assert.Equal(gpo, GuardPolicy.GpoOf("CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System," + Domain));
        Assert.Equal(gpo, GuardPolicy.GpoOf("CN=Machine,CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System," + Domain));
        Assert.Null(GuardPolicy.GpoOf($"CN=Alice,OU=Sales,{Domain}"));
    }

    [Fact]
    public void Dns_zone_rules()
    {
        Assert.NotNull(Policy().CheckDnsZone("_msdcs.corp.example", false, "Add-DnsServerResourceRecord"));
        Assert.Null(Policy().CheckDnsZone("lab.example", true, "Remove-DnsServerZone"));
        Assert.NotNull(Policy().CheckDnsZone("corp.example", true, "Remove-DnsServerZone", isDomainZone: true));
        Assert.NotNull(Policy().CheckDnsZone("_msdcs.corp.example", true, "Remove-DnsServerZone"));
        Assert.NotNull(Policy().CheckDnsZone(null, true, "Remove-DnsServerZone"));
        Assert.Null(Policy().CheckDnsZone("corp.example", false, "Add-DnsServerResourceRecord"));
    }

    [Fact]
    public void Dns_records_the_dc_locator_depends_on_are_refused_in_domain_zones()
    {
        var p = Policy();
        Assert.NotNull(p.CheckDnsRecord("corp.example", "@", true, false, "Add-DnsServerResourceRecord"));
        Assert.NotNull(p.CheckDnsRecord("corp.example", "_ldap._tcp", true, false, "Remove-DnsServerResourceRecord"));
        Assert.NotNull(p.CheckDnsRecord("corp.example", "_kerberos._tcp.Default-First-Site-Name._sites", true, false, "Remove-DnsServerResourceRecord"));
        Assert.NotNull(p.CheckDnsRecord("corp.example", "DomainDnsZones.corp.example.", true, false, "Add-DnsServerResourceRecord"));
        Assert.NotNull(p.CheckDnsRecord("corp.example", "dc01", true, true, "Remove-DnsServerResourceRecord"));
        Assert.Null(p.CheckDnsRecord("corp.example", "app01", true, false, "Add-DnsServerResourceRecord"));
        Assert.Null(p.CheckDnsRecord("corp.example", "_sip._tcp", true, false, "Add-DnsServerResourceRecord"));
        Assert.NotNull(p.CheckDnsRecord("corp.example", "_ldap._tcp.pdc._msdcs", true, false, "Add-DnsServerResourceRecord"));
        Assert.NotNull(p.CheckDnsRecord("corp.example", "gc._msdcs", true, false, "Add-DnsServerResourceRecord"));
        Assert.Equal("200.18.198.in-addr.arpa", GuardPolicy.ReverseZoneName("198.18.200.0/24"));
        Assert.Null(GuardPolicy.ReverseZoneName("fd00::/64"));
        Assert.Null(p.CheckDnsRecord("lab.test", "@", false, false, "Add-DnsServerResourceRecord"));
        Assert.Equal("www", GuardPolicy.RelativeDnsName("corp.example", "www.corp.example."));
        Assert.Equal("@", GuardPolicy.RelativeDnsName("corp.example", "corp.example"));
    }

    [Fact]
    public void Review_findings_policy()
    {
        var p = Policy(o => o.ProtectedObjects = [$"OU=Tier0Servers,OU=IT,{Domain}"]);
        // Linking to an ancestor of a protected OU, or changing a GPO linked there, reaches the protected objects.
        Assert.NotNull(p.CheckLinkTarget($"OU=IT,{Domain}", "New-GPLink"));
        Assert.NotNull(p.CheckGpo(Guid.NewGuid(), [$"OU=IT,{Domain}"], "Set-GPRegistryValue"));
        Assert.Null(p.CheckLinkTarget($"OU=Sales,{Domain}", "New-GPLink"));
        // CN=System and CN=Builtin are Tier-0 locations; the Password Settings Container stays writable.
        Assert.NotNull(p.CheckObject(new GuardTarget($"CN=MicrosoftDNS,CN=System,{Domain}"), "Set-ADObject"));
        Assert.NotNull(p.CheckObject(new GuardTarget($"CN=Builtin,{Domain}"), "Set-ADObject"));
        Assert.Null(p.CheckObject(new GuardTarget($"CN=Remote Desktop Users,CN=Builtin,{Domain}", ObjectSid: "S-1-5-32-555"), "Set-ADObject"));
        Assert.NotNull(p.CheckObject(new GuardTarget($"CN=Administrators,CN=Builtin,{Domain}", ObjectSid: "S-1-5-32-544"), "Set-ADObject"));
        Assert.Null(p.CheckContainer($"CN=Password Settings Container,CN=System,{Domain}", "New-ADFineGrainedPasswordPolicy"));
        // Built-in Administrator by SID, primary groups from the full RID list.
        Assert.NotNull(p.CheckObject(new GuardTarget($"CN=Renamed,CN=Users,{Domain}", ObjectSid: "S-1-5-21-1-2-3-500"), "Set-ADUser"));
        Assert.NotNull(p.CheckObject(new GuardTarget($"CN=Svc,OU=Sales,{Domain}", PrimaryGroupId: 527), "Set-ADUser"));
        // A DNS write without a zone fails closed.
        Assert.NotNull(p.CheckDnsZone(null, false, "Add-DnsServerResourceRecord"));
        // An escaped trailing space is part of the RDN value.
        Assert.Equal(@"OU=x\ ", GuardPolicy.Rdns(@"OU=x\ ,DC=corp")[0]);
    }

    [Fact]
    public void Disabled_guard_allows_everything()
    {
        var policy = Policy(o => o.Enabled = false);
        Assert.Null(policy.CheckObject(new GuardTarget($"CN=Admin,{Domain}", AdminCount: 1), "Set-ADUser"));
        Assert.Null(policy.CheckCa("CRL publication"));
        Assert.Null(policy.CheckDnsZone("x", true, "Remove-DnsServerZone"));
    }
}

public class GuardedExecutorTests
{
    private const string Domain = "DC=corp,DC=example";

    private static (GuardedAdCommandExecutor Guarded, FakeExecutor Inner) Create(Action<GuardOptions>? configure = null)
    {
        var options = new GuardOptions();
        configure?.Invoke(options);
        var policy = new GuardPolicy(options);
        var inner = new FakeExecutor();
        return (new GuardedAdCommandExecutor(inner, policy, new GuardInspector(inner, policy)), inner);
    }

    private static AdRecord Object(string dn, long? adminCount = null, string? sid = null, string? sam = null)
    {
        var r = new AdRecord { ["distinguishedName"] = dn, ["objectGUID"] = Guid.NewGuid() };
        if (adminCount is not null) r["adminCount"] = adminCount;
        if (sid is not null) r["objectSid"] = sid;
        if (sam is not null) r["sAMAccountName"] = sam;
        return r;
    }

    [Fact]
    public async Task Reads_pass_without_inspection()
    {
        var (guarded, inner) = Create();
        await guarded.InvokeAsync(AdCommand.Create(AdCmdlets.GetADUser).With("Identity", "alice"), TestContext.Current.CancellationToken);
        Assert.Single(inner.Commands);
    }

    [Fact]
    public async Task Write_cmdlet_without_the_write_mark_is_still_checked()
    {
        var (guarded, inner) = Create();
        inner.Handler = c => c.Name == AdCmdlets.GetADObject && c.GetParameter("Identity") is not null ? [Object($"CN=Admin,OU=Admins,{Domain}", adminCount: 1)] : [];
        var unmarked = AdCommand.Create(AdCmdlets.SetADObject).With("Identity", Guid.NewGuid().ToString());
        Assert.True(unmarked.IsReadOnly);
        var ex = await Assert.ThrowsAsync<AdCommandException>(() => guarded.InvokeAsync(unmarked, TestContext.Current.CancellationToken));
        Assert.Contains(GuardDenied.Marker, ex.Message);
        Assert.DoesNotContain(unmarked, inner.Commands);
    }

    [Fact]
    public async Task Zone_removal_is_refused_for_a_domain_zone_and_allowed_for_another_zone()
    {
        var (guarded, inner) = Create();
        inner.Handler = c => c.Name switch
        {
            AdCmdlets.GetADRootDSE => [new AdRecord { ["configurationNamingContext"] = $"CN=Configuration,{Domain}" }],
            AdCmdlets.GetADObject when (c.GetParameter("LDAPFilter") as string)?.Contains("dnsRoot=corp.example)") == true
                => [new AdRecord { ["distinguishedName"] = $"CN=CORP,CN=Partitions,CN=Configuration,{Domain}" }],
            _ => [],
        };
        var domainZone = AdCommand.Create(AdCmdlets.RemoveDnsServerZone).With("Name", "corp.example").With("ComputerName", "dc1").Switch("Force").Writes();
        var ex = await Assert.ThrowsAsync<AdCommandException>(() => guarded.InvokeAsync(domainZone, TestContext.Current.CancellationToken));
        Assert.Contains(GuardDenied.Marker, ex.Message);
        Assert.DoesNotContain(domainZone, inner.Commands);

        var testZone = AdCommand.Create(AdCmdlets.RemoveDnsServerZone).With("Name", "e2e.test").With("ComputerName", "dc1").Switch("Force").Writes();
        await guarded.InvokeAsync(testZone, TestContext.Current.CancellationToken);
        Assert.Contains(testZone, inner.Commands);
    }

    [Fact]
    public async Task Move_uses_the_canonical_destination_and_checks_the_subtree()
    {
        var (guarded, inner) = Create();
        var ou = Guid.NewGuid().ToString();
        inner.Handler = c => c.Name switch
        {
            // The destination given with escapes resolves to the Domain Controllers OU.
            AdCmdlets.GetADObject when (c.GetParameter("Identity") as string) == @"OU=Domain\20Controllers," + Domain => [Object($"OU=Domain Controllers,{Domain}")],
            AdCmdlets.GetADObject when (c.GetParameter("Identity") as string) == ou => [Object($"OU=Sales,{Domain}")],
            AdCmdlets.GetADObject when c.GetParameter("SearchBase") as string == $"OU=Sales,{Domain}" && c.GetParameter("Identity") is null
                && (c.GetParameter("LDAPFilter") as string)?.Contains("adminCount=1") == true => [],
            _ => [],
        };
        var move = AdCommand.Create(AdCmdlets.MoveADObject).With("Identity", ou).With("TargetPath", @"OU=Domain\20Controllers," + Domain).Writes();
        var ex = await Assert.ThrowsAsync<AdCommandException>(() => guarded.InvokeAsync(move, TestContext.Current.CancellationToken));
        Assert.Contains("Domain Controllers OU", ex.Message);

        inner.Handler = c => c.Name switch
        {
            AdCmdlets.GetADObject when (c.GetParameter("Identity") as string) == ou => [Object($"OU=Sales,{Domain}")],
            AdCmdlets.GetADObject when (c.GetParameter("LDAPFilter") as string)?.Contains("adminCount=1") == true => [Object($"CN=Admin,OU=Sales,{Domain}", adminCount: 1)],
            _ => [],
        };
        var delete = AdCommand.Create(AdCmdlets.RemoveADObject).With("Identity", ou).Switch("Recursive").Writes();
        ex = await Assert.ThrowsAsync<AdCommandException>(() => guarded.InvokeAsync(delete, TestContext.Current.CancellationToken));
        Assert.Contains("contains the Tier-0 object", ex.Message);
        Assert.DoesNotContain(delete, inner.Commands);
    }

    [Fact]
    public async Task Restore_of_a_deleted_gpo_container_is_judged_as_its_gpo()
    {
        var (guarded, inner) = Create();
        var gpo = Guid.NewGuid();
        inner.Handler = c => c.Name switch
        {
            AdCmdlets.GetADRootDSE => [new AdRecord { ["configurationNamingContext"] = $"CN=Configuration,{Domain}" }],
            AdCmdlets.GetADObject when c.GetParameter("Identity") is not null => [new AdRecord
            {
                ["distinguishedName"] = $"CN={{{gpo}}}\0ADEL:x,CN=Deleted Objects,{Domain}",
                ["objectGUID"] = Guid.NewGuid(),
                ["lastKnownParent"] = $"CN=Policies,CN=System,{Domain}",
                ["msDS-LastKnownRDN"] = "{" + gpo + "}",
            }],
            _ => [],
        };
        var restore = AdCommand.Create(AdCmdlets.RestoreADObject).With("Identity", Guid.NewGuid().ToString()).Writes();
        await guarded.InvokeAsync(restore, TestContext.Current.CancellationToken);
        Assert.Contains(restore, inner.Commands);
    }

    [Fact]
    public async Task Restore_to_an_unknown_target_path_is_refused()
    {
        var (guarded, inner) = Create();
        inner.Handler = c => c.GetParameter("Identity") is string id && id.StartsWith("OU=Gone", StringComparison.Ordinal)
            ? throw new AdCommandException(AdErrorKind.NotFound, c.Name, "not found")
            : [];
        var write = AdCommand.Create(AdCmdlets.RestoreADObject).With("Identity", Guid.NewGuid()).With("TargetPath", $"OU=Gone,{Domain}").Writes();
        var ex = await Assert.ThrowsAsync<AdCommandException>(() => guarded.InvokeAsync(write, TestContext.Current.CancellationToken));
        Assert.Contains("destination is unknown", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Reverse_zone_given_by_network_id_is_allowed()
    {
        var (guarded, _) = Create();
        var write = AdCommand.Create(AdCmdlets.AddDnsServerPrimaryZone).With("NetworkId", "198.18.200.0/24").With("ReplicationScope", "Domain").Writes();
        await guarded.CheckAsync(write, TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task Every_allowlisted_write_cmdlet_has_a_rule()
    {
        // Each cmdlet on the compile-time allowlist that is not a Get- cmdlet must reach a specific rule, never the "does not know" refusal.
        var names = typeof(AdCmdlets).GetFields(System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Static)
            .Where(f => f.IsLiteral && f.FieldType == typeof(string)).Select(f => (string)f.GetRawConstantValue()!)
            .Where(n => AdCmdlets.IsAllowed(n) && !n.StartsWith("Get-", StringComparison.OrdinalIgnoreCase)).ToList();
        Assert.NotEmpty(names);
        var (guarded, _) = Create();
        foreach (var name in names)
        {
            var command = AdCommand.Create(name).Writes();
            var ex = await Record.ExceptionAsync(() => guarded.CheckAsync(command, TestContext.Current.CancellationToken));
            Assert.False(ex?.Message.Contains("does not know how to check", StringComparison.Ordinal) == true, $"{name} has no guard rule");
        }
    }

    [Fact]
    public async Task Write_to_ordinary_user_reaches_the_executor()
    {
        var (guarded, inner) = Create();
        inner.Handler = c => c.Name == AdCmdlets.GetADObject && c.GetParameter("Identity") is not null ? [Object($"CN=Alice,OU=Sales,{Domain}")] : [];
        var write = AdCommand.Create(AdCmdlets.SetADUser).With("Identity", Guid.NewGuid().ToString()).With("Server", "dc1").Writes();
        await guarded.InvokeAsync(write, TestContext.Current.CancellationToken);
        Assert.Contains(write, inner.Commands);
    }

    [Fact]
    public async Task Write_to_tier0_user_is_refused_before_anything_is_written()
    {
        var (guarded, inner) = Create();
        inner.Handler = c => c.Name == AdCmdlets.GetADObject && c.GetParameter("Identity") is not null ? [Object($"CN=Admin,OU=Admins,{Domain}", adminCount: 1)] : [];
        var write = AdCommand.Create(AdCmdlets.SetADAccountPassword).With("Identity", Guid.NewGuid().ToString()).Switch("Reset").Writes();
        var ex = await Assert.ThrowsAsync<AdCommandException>(() => guarded.InvokeAsync(write, TestContext.Current.CancellationToken));
        Assert.Equal(AdErrorKind.AccessDenied, ex.Kind);
        Assert.Contains(GuardDenied.Marker, ex.Message);
        Assert.DoesNotContain(write, inner.Commands);
    }

    [Fact]
    public async Task Nested_membership_is_found_through_the_chain_query()
    {
        var (guarded, inner) = Create();
        inner.Handler = c => c.Name != AdCmdlets.GetADObject ? []
            : c.GetParameter("Identity") is not null ? [Object($"CN=Bob,OU=IT,{Domain}")]
            : c.GetParameter("LDAPFilter") is string f && f.Contains("1.2.840.113556.1.4.1941") ? [Object($"CN=Domain Admins,CN=Users,{Domain}", sid: "S-1-5-21-1-2-3-512", sam: "Domain Admins")]
            : [];
        var write = AdCommand.Create(AdCmdlets.DisableADAccount).With("Identity", Guid.NewGuid().ToString()).Writes();
        var ex = await Assert.ThrowsAsync<AdCommandException>(() => guarded.InvokeAsync(write, TestContext.Current.CancellationToken));
        Assert.Contains("Domain Admins", ex.Message);
    }

    [Fact]
    public async Task Creating_outside_the_scope_is_refused()
    {
        var (guarded, _) = Create(o => o.WriteScope = [$"OU=Lab,{Domain}"]);
        var write = AdCommand.Create(AdCmdlets.NewADUser).With("Name", "x").With("Path", $"OU=Sales,{Domain}").Writes();
        await Assert.ThrowsAsync<AdCommandException>(() => guarded.InvokeAsync(write, TestContext.Current.CancellationToken));
        var noPath = AdCommand.Create(AdCmdlets.NewADUser).With("Name", "x").Writes();
        await Assert.ThrowsAsync<AdCommandException>(() => guarded.InvokeAsync(noPath, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Gpo_linked_to_the_domain_root_is_refused()
    {
        var gpo = Guid.NewGuid();
        var (guarded, inner) = Create();
        inner.Handler = c => c.GetParameter("LDAPFilter") is string f && f.Contains("gPLink") && c.GetParameter("SearchBase") is null or Domain ? [Object(Domain)] : [];
        var write = AdCommand.Create(AdCmdlets.SetGPRegistryValue).With("Guid", gpo).With("Key", "HKLM\\Software\\X").Writes();
        await Assert.ThrowsAsync<AdCommandException>(() => guarded.InvokeAsync(write, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Ca_restart_is_refused_by_default()
    {
        var (guarded, _) = Create();
        var write = AdCommand.Create(AdCmdlets.InvokeCimMethod).With("MethodName", "StopService").Writes();
        await Assert.ThrowsAsync<AdCommandException>(() => guarded.InvokeAsync(write, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Gpc_attribute_change_is_judged_as_its_gpo()
    {
        var (guarded, inner) = Create();
        inner.Handler = c => c.Name == AdCmdlets.GetADObject && c.GetParameter("Identity") is not null
            ? [Object("CN={6AC1786C-016F-11D2-945F-00C04FB984F9},CN=Policies,CN=System," + Domain)]
            : [];
        var write = AdCommand.Create(AdCmdlets.SetADObject).With("Identity", Guid.NewGuid().ToString()).Writes();
        var ex = await Assert.ThrowsAsync<AdCommandException>(() => guarded.InvokeAsync(write, TestContext.Current.CancellationToken));
        Assert.Contains("Tier-0 GPO", ex.Message);
    }
}
