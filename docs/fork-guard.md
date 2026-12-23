# Guard (fork extension)

This fork of [forestallio/ActiveDirectoryMCP](https://github.com/forestallio/ActiveDirectoryMCP) adds an optional guard in front of every write.
Upstream deliberately makes no decisions (PLAN §2 #13); the guard lives only in this fork. Bug fixes go upstream as separate pull requests
from branches based on `upstream/main`.

The guard protects against mistakes of the model, not against a hostile user. It is **not a security boundary**: an agent with shell access can
reach Active Directory without the MCP server. The boundary stays the AD permissions of the account that runs the server, so use an account
that is delegated only the OUs the assistant should change.

## What it checks

The guard decorates the four write paths that upstream registers through dependency injection, so every write is checked before it is sent:

| Write path | Covers | Checked as |
|---|---|---|
| `IAdCommandExecutor` | AD, Group Policy and DNS cmdlets | The object named by `-Identity`, the container in `-Path` / `-TargetPath`, the GPO in `-Guid`, the link target in `-Target`, the DNS zone |
| `ISecurityDescriptorAccess` | ACL, owner and SACL writes | The object |
| `IGpoFiles` | Security settings, audit policy and preferences in SYSVOL | The GPO and where it is linked |
| `ICaAdministration` | CA settings, approvals, revocation, CRLs | Refused while `ProtectCa` is on |

A write the guard does not know how to check is refused.

Tier-0 means: `adminCount=1`; the well-known privileged groups (Domain Admins, Domain Controllers, Schema Admins, Enterprise Admins,
Read-only Domain Controllers, Key Admins, Enterprise Key Admins, Administrators, Account/Server/Print/Backup Operators, Cryptographic Operators)
and their nested members in the same domain; groups listed in `ProtectedGroups` (default `DnsAdmins`); krbtgt; objects whose primary group is a
domain controller or privileged group; the Domain Controllers OU; AdminSDHolder; the domain root; the configuration and schema partitions; the
Default Domain Policy and Default Domain Controllers Policy; and every GPO linked to the domain root, the Domain Controllers OU or a site.
A change to a Group Policy container object is judged as a change to its GPO.

DNS: records in zones listed in `ProtectedDnsZones` (default `_msdcs.*`) are not changed, and the zone of an Active Directory domain (a
crossRef `dnsRoot` in the forest) is never removed. Other zones, such as lab or reverse zones, can be removed, so that the rollback of a
zone the server created works.

## Configuration

Only in `appsettings.json` next to the exe or in `%APPDATA%\ActiveDirectoryMCP\config.json`. `ADMCP__*` environment variables and tool
parameters cannot change it, so an MCP client configuration cannot switch the guard off. It is active only in `ReadWrite` mode.

```json
{
  "ActiveDirectoryMCP": {
    "Guard": {
      "Enabled": true,
      "ProtectTier0": true,
      "WriteScope": [ "OU=Lab,DC=example,DC=com" ],
      "ProtectedObjects": [ "OU=Tier0,DC=example,DC=com", "svc-backup" ],
      "ProtectedGroups": [ "DnsAdmins" ],
      "ProtectCa": true,
      "AllowConfigurationPartitionWrites": false,
      "ProtectedDnsZones": [ "_msdcs.*" ]
    }
  }
}
```

An empty `WriteScope` means no OU restriction. Every refusal comes back as an access-denied error that names the reason.

## Known limitations

- `dryRun` does not write, so it does not reach the guard: a dry run can succeed and the real run be refused.
- Nested membership is resolved in the target's domain only (LDAP_MATCHING_RULE_IN_CHAIN). Membership in Enterprise or Schema Admins through
  another domain of the forest is caught only through `adminCount`.
- `adminCount` is set by SDProp, by default every 60 minutes; a freshly added admin is caught by the membership check instead.
- The guard reads the target before the write. A change by another tool between that read and the write is not seen.

## Lab test

`tests/lab/Invoke-GuardTest.ps1` checks the guard end to end against a lab domain. It copies the published server to a work folder, writes a
guard configuration with `WriteScope = OU=<OuName>,<domain>` next to the copy, and probes allowed and refused writes. Run it as a lab Domain
Admin, so that a refusal can only come from the guard; every refusal must carry the text "refused by the guard". A write that should have been
refused but went through is rolled back at once and reported as FAIL.

```powershell
.\tests\lab\Invoke-GuardTest.ps1 -ServerExe C:\ADMCP\server\ActiveDirectoryMCP.exe -LabDomain corp.example -OuName Lab
```

Removing a domain zone is covered by the unit tests only, because a failing guard would remove a real zone.
