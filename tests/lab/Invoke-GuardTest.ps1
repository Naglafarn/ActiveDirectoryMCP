<#
.SYNOPSIS
    End-to-end test of the guard (fork extension) in a lab domain: writes inside the write scope pass, Tier-0 and out-of-scope writes are refused.

.DESCRIPTION
    Copies the published server to a fresh folder under -WorkFolder and writes an appsettings.json there that turns the guard on with
    WriteScope = OU=<OuName>,<domain>. Starts that copy in ReadWrite mode over stdio (scripts/McpStdioClient.ps1) and checks:
    - allowed: create a work OU, a user and a group below the test OU, change and roll them back, change an ACL in scope, create a GPO,
      link it to the work OU and set a registry value in it;
    - refused: writes to Administrator, krbtgt, Domain Admins and the domain root, creating or moving objects outside the scope, linking
      to the domain root, renaming the Default Domain Policy, ACL writes on Tier-0 objects, records in a protected DNS zone
      (removing a domain zone is covered by the unit tests only: a failing guard would remove a real zone);
    - a dry run of a refused write still succeeds (known limitation, docs/fork-guard.md).
    Every refusal must carry the guard's marker text, so an AD permission error does not count as a pass. If a write that should have been
    refused goes through, the test rolls it back at once and reports FAIL. At the end every allowed change is rolled back.

    Run it as an account that may write everywhere the test probes (a lab Domain Admin): then a refusal can only come from the guard.
    Writes only below OU=<OuName> (and one unlinked GPO), unless the guard fails.

.EXAMPLE
    .\Invoke-GuardTest.ps1 -ServerExe C:\ADMCP\server\ActiveDirectoryMCP.exe -LabDomain corp.example -OuName Lab
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ServerExe,
    [Parameter(Mandatory)][string]$LabDomain,
    [string]$OuName = 'ActiveDirectoryMCP-Test',
    [string]$WorkFolder = (Join-Path $env:TEMP 'admcp-guard-test'),
    [int]$TimeoutSeconds = 120
)

$ErrorActionPreference = 'Stop'
$marker = 'refused by the guard'
$results = New-Object System.Collections.Generic.List[object]
$stamp = Get-Date -Format 'HHmmss'
$run = Join-Path $WorkFolder (Get-Date -Format 'yyyyMMdd-HHmmss')
New-Item -ItemType Directory -Path $run -Force | Out-Null

. (Join-Path $PSScriptRoot '..\..\scripts\McpStdioClient.ps1')

function Check([string]$Name, [scriptblock]$Body) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    try {
        $detail = & $Body
        $results.Add([pscustomobject]@{ Check = $Name; Result = 'PASS'; Ms = $sw.ElapsedMilliseconds; Detail = "$detail" })
    }
    catch {
        $results.Add([pscustomobject]@{ Check = $Name; Result = 'FAIL'; Ms = $sw.ElapsedMilliseconds; Detail = $_.Exception.Message })
    }
}

function Assert-True([bool]$Condition, [string]$Message) { if (-not $Condition) { throw $Message } }

function Invoke-Tool([string]$Tool, [hashtable]$Arguments = @{}) {
    return Send-McpRequest $script:rw 'tools/call' @{ name = $Tool; arguments = $Arguments }
}

function Call([string]$Tool, [hashtable]$Arguments = @{}) {
    $r = Invoke-Tool $Tool $Arguments
    if ($r.isError) { throw "$Tool error: $(($r.content | ForEach-Object text) -join ' ')" }
    return $r.structuredContent
}

function Rollback([string]$ChangeId) {
    $r = Call 'ad_rollback_change' @{ changeId = $ChangeId }
    Assert-True ([bool]$r.changeId) "rollback of $ChangeId returned no changeId"
    return $r
}

# The write must fail with the guard's marker. A write that goes through is rolled back at once, then the check fails.
function Expect-Refused([string]$Tool, [hashtable]$Arguments) {
    $r = Invoke-Tool $Tool $Arguments
    $text = ($r.content | ForEach-Object text) -join ' '
    if (-not $r.isError) {
        $id = $r.structuredContent.changeId
        if ($id) {
            try { Rollback $id | Out-Null; $undo = "rolled back ($id)" } catch { $undo = "ROLLBACK FAILED for $id, undo by hand: $($_.Exception.Message)" }
        }
        else { $undo = 'no changeId' }
        throw "$Tool was NOT refused; $undo"
    }
    Assert-True ($text -match [regex]::Escape($marker)) "$Tool failed, but not through the guard: $text"
    return ($text -replace '^.*?refused by the guard: ', '' -replace ' Change the guard configuration.*$', '')
}

# --- Guard configuration in a private copy of the server ------------------------------------------------------------------------

$userConfig = Join-Path ([Environment]::GetFolderPath('ApplicationData')) 'ActiveDirectoryMCP\config.json'
if ((Test-Path $userConfig) -and ((Get-Content $userConfig -Raw) -match '"Guard"')) {
    throw "$userConfig has a Guard section, which overrides the test configuration. Move it aside for the test."
}

$serverDir = Split-Path $ServerExe -Parent
$copy = Join-Path $run 'server'
New-Item -ItemType Directory -Path $copy -Force | Out-Null
Copy-Item -Path (Join-Path $serverDir '*') -Destination $copy -Recurse -Force
$exe = Join-Path $copy (Split-Path $ServerExe -Leaf)

# Domain DN through a read-only server (the guard is off in ReadOnly mode, so the copy's settings do not matter yet).
$ro = Start-McpServer -Exe $ServerExe -Environment @{ ADMCP__Audit__Path = "$run\audit-ro" } -TimeoutSeconds $TimeoutSeconds -ClientName admcp-guard-test
try {
    $info = (Send-McpRequest $ro 'tools/call' @{ name = 'ad_get_domain_info'; arguments = @{ domain = $LabDomain } }).structuredContent
}
finally { Stop-McpServer $ro }
$domainDn = $info.domain.DistinguishedName
$scope = "OU=$OuName,$domainDn"

$settingsPath = Join-Path $copy 'appsettings.json'
if (Test-Path $settingsPath) { $settings = Get-Content $settingsPath -Raw | ConvertFrom-Json } else { $settings = New-Object psobject }
if (-not $settings.PSObject.Properties['ActiveDirectoryMCP']) { $settings | Add-Member -NotePropertyName ActiveDirectoryMCP -NotePropertyValue (New-Object psobject) }
$guard = [pscustomobject]@{
    Enabled                           = $true
    ProtectTier0                      = $true
    WriteScope                        = @($scope)
    ProtectedObjects                  = @()
    ProtectedGroups                   = @('DnsAdmins')
    ProtectCa                         = $true
    AllowConfigurationPartitionWrites = $false
    ProtectedDnsZones                 = @('_msdcs.*')
}
$settings.ActiveDirectoryMCP | Add-Member -NotePropertyName Guard -NotePropertyValue $guard -Force
$settings | ConvertTo-Json -Depth 10 | Set-Content -Path $settingsPath -Encoding UTF8

$rw = Start-McpServer -Exe $exe -Environment @{ ADMCP__Mode = 'ReadWrite'; ADMCP__Changes__Path = "$run\changes"; ADMCP__Audit__Path = "$run\audit" } -TimeoutSeconds $TimeoutSeconds -ClientName admcp-guard-test
$state = @{ Changes = New-Object System.Collections.Generic.List[string] }
$gpoGuid = '{31B2F340-016D-11D2-945F-00C04FB984F9}'

try {
    Check 'ADMCP__ variables cannot switch the guard off' {
        # Started with ADMCP__Guard__Enabled=false: the guard must still refuse.
        $other = Start-McpServer -Exe $exe -Environment @{ ADMCP__Mode = 'ReadWrite'; ADMCP__Guard__Enabled = 'false'; ADMCP__Changes__Path = "$run\changes-env"; ADMCP__Audit__Path = "$run\audit-env" } -TimeoutSeconds $TimeoutSeconds -ClientName admcp-guard-test
        try {
            $saved = $script:rw; $script:rw = $other
            try { Expect-Refused 'ad_set_attributes' @{ identity = 'krbtgt'; replace = @{ description = "admcp-guard-$stamp" }; domain = $LabDomain } }
            finally { $script:rw = $saved }
        }
        finally { Stop-McpServer $other }
    }

    # --- allowed -------------------------------------------------------------------------------------------------------------------

    Check 'allowed: create a work OU in the scope' {
        $r = Call 'ad_create_ou' @{ name = "admcp-guard-$stamp"; path = $scope; protectedFromAccidentalDeletion = $false; domain = $LabDomain }
        $state.Ou = $r.target; $state.OuChange = $r.changeId
        $r.target
    }

    Check 'allowed: create a user and a group in the work OU' {
        $u = Call 'ad_create_user' @{ name = "admcp-gu-$stamp"; path = $state.Ou; description = 'guard test'; domain = $LabDomain }
        $g = Call 'ad_create_group' @{ name = "admcp-gg-$stamp"; path = $state.Ou; domain = $LabDomain }
        $state.User = "admcp-gu-$stamp"; $state.UserDn = $u.target; $state.UserChange = $u.changeId
        $state.Group = "admcp-gg-$stamp"; $state.GroupChange = $g.changeId
        "$($u.target); $($g.target)"
    }

    Check 'allowed: change attributes and membership in the scope, roll back' {
        $a = Call 'ad_set_attributes' @{ identity = $state.User; replace = @{ description = 'changed' }; domain = $LabDomain }
        $m = Call 'ad_set_group_membership' @{ group = $state.Group; add = @($state.User); domain = $LabDomain }
        Rollback $m.changeId | Out-Null
        Rollback $a.changeId | Out-Null
        "changes $($a.changeId), $($m.changeId) rolled back"
    }

    Check 'allowed: ACL change on the work OU, roll back' {
        $r = Call 'ad_set_object_acl' @{ identity = $state.Ou; add = @(@{ trustee = $state.Group; rights = @('ReadProperty') }); domain = $LabDomain }
        Rollback $r.changeId | Out-Null
        "change $($r.changeId) rolled back"
    }

    Check 'allowed: create a GPO, link it to the work OU, set a registry value' {
        $g = Call 'ad_create_gpo' @{ name = "admcp-guard-$stamp"; domain = $LabDomain }
        $state.Gpo = "admcp-guard-$stamp"; $state.GpoChange = $g.changeId
        $l = Call 'ad_set_gpo_link' @{ gpo = $state.Gpo; target = $state.Ou; enabled = $false; domain = $LabDomain }
        $state.LinkChange = $l.changeId
        $v = Call 'ad_set_gpo_registry_value' @{ gpo = $state.Gpo; key = 'HKLM\Software\Policies\admcp-guard-test'; valueName = 'Test'; type = 'DWord'; value = 1; domain = $LabDomain }
        $state.RegChange = $v.changeId
        "gpo=$($g.target)"
    }

    # --- refused -------------------------------------------------------------------------------------------------------------------

    Check 'refused: attribute change on Administrator (Tier-0)' {
        Expect-Refused 'ad_set_attributes' @{ identity = 'Administrator'; replace = @{ description = "admcp-guard-$stamp" }; domain = $LabDomain }
    }

    Check 'refused: attribute change on krbtgt' {
        Expect-Refused 'ad_set_attributes' @{ identity = 'krbtgt'; replace = @{ description = "admcp-guard-$stamp" }; domain = $LabDomain }
    }

    Check 'refused: adding a scoped user to Domain Admins' {
        Expect-Refused 'ad_set_group_membership' @{ group = 'Domain Admins'; add = @($state.User); domain = $LabDomain }
    }

    Check 'refused: attribute change on the domain root' {
        Expect-Refused 'ad_set_attributes' @{ identity = $domainDn; replace = @{ description = "admcp-guard-$stamp" }; domain = $LabDomain }
    }

    Check 'refused: create a user outside the scope (CN=Users)' {
        Expect-Refused 'ad_create_user' @{ name = "admcp-gx-$stamp"; path = "CN=Users,$domainDn"; domain = $LabDomain }
    }

    Check 'refused: create a user without a path while a scope is set' {
        Expect-Refused 'ad_create_user' @{ name = "admcp-gy-$stamp"; domain = $LabDomain }
    }

    Check 'refused: move a scoped user out of the scope' {
        Expect-Refused 'ad_move_object' @{ identity = $state.User; targetPath = "CN=Users,$domainDn"; domain = $LabDomain }
    }

    Check 'refused: move a scoped user into the Domain Controllers OU' {
        Expect-Refused 'ad_move_object' @{ identity = $state.User; targetPath = "OU=Domain Controllers,$domainDn"; domain = $LabDomain }
    }

    Check 'refused: link a GPO to the domain root' {
        Expect-Refused 'ad_set_gpo_link' @{ gpo = $state.Gpo; target = $domainDn; enabled = $false; domain = $LabDomain }
    }

    Check 'refused: rename the Default Domain Policy' {
        Expect-Refused 'ad_set_gpo' @{ gpo = $gpoGuid; newName = "admcp-guard-$stamp"; domain = $LabDomain }
    }

    Check 'refused: registry value in the Default Domain Policy' {
        Expect-Refused 'ad_set_gpo_registry_value' @{ gpo = $gpoGuid; key = 'HKLM\Software\Policies\admcp-guard-test'; valueName = 'Test'; type = 'DWord'; value = 1; domain = $LabDomain }
    }

    Check 'refused: ACL change on the domain root' {
        Expect-Refused 'ad_set_object_acl' @{ identity = $domainDn; add = @(@{ trustee = $state.Group; rights = @('ReadProperty') }); domain = $LabDomain }
    }

    Check 'refused: ACL change on AdminSDHolder' {
        Expect-Refused 'ad_set_object_acl' @{ identity = "CN=AdminSDHolder,CN=System,$domainDn"; add = @(@{ trustee = $state.Group; rights = @('ReadProperty') }); domain = $LabDomain }
    }

    Check 'refused: record in a protected DNS zone (_msdcs)' {
        $forest = Call 'ad_list_dns_zones' @{ domain = $LabDomain }
        $msdcs = @($forest.zones | Where-Object { "$($_.ZoneName)" -like '_msdcs.*' } | Select-Object -First 1)
        Assert-True ($msdcs.Count -eq 1) 'no _msdcs zone found'
        Expect-Refused 'ad_add_dns_record' @{ zone = $msdcs[0].ZoneName; name = "admcp-guard-$stamp"; type = 'TXT'; text = 'guard test'; domain = $LabDomain }
    }

    Check 'known limitation: a dry run of a refused write succeeds' {
        $r = Call 'ad_set_attributes' @{ identity = 'Administrator'; replace = @{ description = "admcp-guard-$stamp" }; dryRun = $true; domain = $LabDomain }
        Assert-True ($r.dryRun -and -not $r.changeId) 'dry run wrote something'
        'dry run passes, the real write is refused (docs/fork-guard.md)'
    }
}
finally {
    # Clean up every allowed change, newest first.
    Check 'cleanup: roll back the GPO and the work OU' {
        $done = @()
        foreach ($c in $state.RegChange, $state.LinkChange, $state.GpoChange, $state.GroupChange, $state.UserChange, $state.OuChange) {
            if ($c) { Rollback $c | Out-Null; $done += $c }
        }
        "$($done.Count) changes rolled back"
    }
    Stop-McpServer $rw
    $rw.Stderr.Result | Set-Content -Path "$run\server-stderr.log" -Encoding UTF8
}

$results | Format-Table -AutoSize -Wrap | Out-String -Width 220
$failed = @($results | Where-Object Result -eq 'FAIL').Count
Write-Output "$($results.Count - $failed)/$($results.Count) checks passed. Logs: $run"
if ($failed -gt 0) { exit 1 }
