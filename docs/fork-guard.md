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

A write the guard does not know how to check is refused: only cmdlets that change the object named by `-Identity` are checked by that
object, every other write cmdlet needs its own rule. Containers and link targets given by the caller (`-Path`, `-TargetPath`, `-Target`)
are first resolved to the distinguished name as Active Directory spells it, so escaping or a GUID cannot hide a Tier-0 location. Every read
the guard needs fails closed: when it cannot be done, the write is refused.

Tier-0 means: `adminCount=1`; the well-known privileged groups (Domain Admins, Domain Controllers, Schema Admins, Enterprise Admins,
Read-only and Enterprise Read-only Domain Controllers, Cloneable Domain Controllers, Key Admins, Enterprise Key Admins, Administrators,
Account/Server/Print/Backup Operators, Cryptographic Operators) and their nested members in the same domain; groups listed in
`ProtectedGroups` (default `DnsAdmins`); krbtgt and the built-in Administrator (RID 500); objects whose primary group is one of these groups;
the Domain Controllers OU; `CN=System` (with AdminSDHolder) except the Password Settings Container; the `CN=Builtin` container itself (its
privileged groups by SID, the others such as Remote Desktop Users stay manageable); the domain root; the
configuration and schema partitions; the Default Domain Policy and Default Domain Controllers Policy; and every GPO linked to the domain root,
the Domain Controllers OU, a site, or an OU that contains an object listed in `ProtectedObjects`. A change to a Group Policy container object
is judged as a change to its GPO.

Moving, renaming or deleting a container is refused when an object with `adminCount=1`, an account whose primary group is a Tier-0 group
(domain controllers) or an object listed in `ProtectedObjects` lies below it. Orphaned `adminCount=1` accounts (former admins) therefore
also block such a move or deletion until `adminCount` is cleared. An ACL change on a container is refused when a domain controller account
or a `ProtectedObjects` entry lies below it, because they inherit it (`adminCount=1` objects do not: SDProp turns inheritance off).

DNS: records in zones listed in `ProtectedDnsZones` (default `_msdcs.*`) are not changed, and the zone of an Active Directory domain (a
crossRef `dnsRoot` in the forest) is never removed. In a domain zone, the records the DC locator depends on are not changed: the zone apex
(`@`), names with a label a domain controller registers (`_ldap`, `_kerberos`, `_kpasswd`, `_gc`, `_sites`, `_msdcs`, `DomainDnsZones`,
`ForestDnsZones`), and the host records of domain controllers. An application's own SRV record (for example `_sip._tcp`) stays writable.
Other zones, such as lab or reverse zones, can be created and removed, so that the rollback of a zone the server created works; a reverse
zone given only by `-NetworkId` is checked under its derived `in-addr.arpa` name.

## Configuration

Only in `%APPDATA%\ActiveDirectoryMCP\config.json` or in `appsettings.json` next to the exe. The Guard section is taken whole from one
file: config.json when it has a Guard section, otherwise appsettings.json (layered files would merge lists such as `WriteScope` by index).
A Guard section in config.json does not inherit keys from appsettings.json: missing keys take the defaults. Without any Guard section the
guard is on with the defaults below, in ReadWrite mode. `ADMCP__*` environment variables and tool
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
  another domain of the forest is caught only through `adminCount`. GPO links are read in the GPO's domain and in the sites, not in other
  domains of the forest.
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
