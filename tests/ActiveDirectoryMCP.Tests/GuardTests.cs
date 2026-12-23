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
