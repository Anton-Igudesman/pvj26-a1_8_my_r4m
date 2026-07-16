<#
.SYNOPSIS
    Inventories every GPO in the domain and produces a readable summary.

.DESCRIPTION
    Read-only. Collects each GPO's status, links (and where they're linked),
    security filtering, WMI filter, and flags common problems: unlinked GPOs,
    empty GPOs (no settings), GPOs with a half-disabled config, and GPOs linked
    at the domain root. Writes an HTML report and a CSV alongside it.

    Run on a DC or a machine with RSAT (GroupPolicy + ActiveDirectory modules).

.EXAMPLE
    .\10-GPO-Inventory.ps1
    .\10-GPO-Inventory.ps1 -OutputFolder C:\LabReports
#>

[CmdletBinding()]
param(
    [string] $OutputFolder = "$env:USERPROFILE\Desktop\GPO-Reports"
)

$ErrorActionPreference = "Stop"
Import-Module GroupPolicy
Import-Module ActiveDirectory

$null   = New-Item -ItemType Directory -Path $OutputFolder -Force
$stamp  = Get-Date -Format "yyyyMMdd-HHmmss"
$domain = (Get-ADDomain).DNSRoot
$rootDN = (Get-ADDomain).DistinguishedName

Write-Host "Collecting GPOs from $domain ..." -ForegroundColor Cyan
$allGpos = Get-GPO -All | Sort-Object DisplayName

# Build a map of GPO GUID -> list of OUs/containers it is linked to, by scanning
# gPLink on the domain root, all OUs, and the Sites container.
Write-Host "Mapping GPO links across the domain..." -ForegroundColor Cyan
$linkTargets = @()
$linkTargets += Get-ADObject -Identity $rootDN -Properties gPLink, name |
    Select-Object @{n='DN';e={$_.DistinguishedName}}, @{n='Name';e={$domain}}, gPLink
$linkTargets += Get-ADOrganizationalUnit -Filter * -Properties gPLink |
    Select-Object @{n='DN';e={$_.DistinguishedName}}, Name, gPLink

# GUID -> array of container display names
$linksByGuid = @{}
foreach ($t in $linkTargets) {
    if ([string]::IsNullOrWhiteSpace($t.gPLink)) { continue }
    # gPLink format: [LDAP://cn={GUID},cn=policies,cn=system,DC=...;<flags>]
    foreach ($m in [regex]::Matches($t.gPLink, '\{[0-9A-Fa-f\-]+\}')) {
        $guid = $m.Value.Trim('{','}').ToLower()
        if (-not $linksByGuid.ContainsKey($guid)) { $linksByGuid[$guid] = @() }
        $linksByGuid[$guid] += $t.Name
    }
}

function Get-GpoSettingsState {
    # Returns 'Empty', 'ComputerOnly', 'UserOnly', or 'Both' based on the XML report.
    param($Gpo)
    [xml]$xml = Get-GPOReport -Guid $Gpo.Id -ReportType Xml
    $hasComp = $null -ne $xml.GPO.Computer.ExtensionData
    $hasUser = $null -ne $xml.GPO.User.ExtensionData
    if ($hasComp -and $hasUser) { return 'Both' }
    elseif ($hasComp)          { return 'ComputerOnly' }
    elseif ($hasUser)          { return 'UserOnly' }
    else                       { return 'Empty' }
}

$rows = foreach ($gpo in $allGpos) {
    $guid   = $gpo.Id.ToString().ToLower()
    $links  = if ($linksByGuid.ContainsKey($guid)) { $linksByGuid[$guid] } else { @() }
    $state  = Get-GpoSettingsState -Gpo $gpo

    # Security filtering (who the GPO applies to).
    $perms = Get-GPPermission -Guid $gpo.Id -All |
        Where-Object { $_.Permission -match 'GpoApply' } |
        ForEach-Object { $_.Trustee.Name }
    $wmi = if ($gpo.WmiFilter) { $gpo.WmiFilter.Name } else { "" }

    [pscustomobject]@{
        Name            = $gpo.DisplayName
        Status          = $gpo.GpoStatus     # AllSettingsEnabled / *Disabled
        SettingsState   = $state
        LinkCount       = $links.Count
        LinkedTo        = ($links -join "; ")
        LinkedAtRoot    = [bool]($links -contains $domain)
        SecurityFilter  = ($perms -join "; ")
        WmiFilter       = $wmi
        Created         = $gpo.CreationTime
        Modified        = $gpo.ModificationTime
        Id              = $gpo.Id
    }
}

# --- CSV -----------------------------------------------------------------
$csvPath = Join-Path $OutputFolder "GPO-Inventory-$stamp.csv"
$rows | Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8

# --- Flag summaries -------------------------------------------------------
$unlinked   = $rows | Where-Object LinkCount -eq 0
$empty      = $rows | Where-Object SettingsState -eq 'Empty'
$rootLinked = $rows | Where-Object LinkedAtRoot
$halfOff    = $rows | Where-Object { $_.Status -ne 'AllSettingsEnabled' }

# --- HTML report ----------------------------------------------------------
$style = @"
<style>
body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#1b1b1b}
h1{margin-bottom:0} h2{margin-top:28px;border-bottom:2px solid #ddd;padding-bottom:4px}
table{border-collapse:collapse;width:100%;font-size:13px;margin-top:8px}
th,td{border:1px solid #ccc;padding:6px 8px;text-align:left;vertical-align:top}
th{background:#f2f2f2} tr:nth-child(even){background:#fafafa}
.flag{color:#b00} .ok{color:#0a0} .card{display:inline-block;margin:6px 14px 6px 0;
padding:10px 16px;background:#f2f6ff;border-left:4px solid #3b6cff;border-radius:4px}
.muted{color:#777;font-size:12px}
</style>
"@

$cards = @"
<div>
<span class='card'>Total GPOs: <b>$($rows.Count)</b></span>
<span class='card'>Unlinked: <b>$($unlinked.Count)</b></span>
<span class='card'>Empty (no settings): <b>$($empty.Count)</b></span>
<span class='card'>Linked at domain root: <b>$($rootLinked.Count)</b></span>
<span class='card'>Partially disabled: <b>$($halfOff.Count)</b></span>
</div>
"@

$mainTable = $rows | Select-Object Name, Status, SettingsState, LinkCount, LinkedTo,
    @{n='Root';e={ if($_.LinkedAtRoot){'YES'}else{''} }}, SecurityFilter, WmiFilter, Modified |
    ConvertTo-Html -Fragment

function Flag-Table($data, $props) {
    if (-not $data) { return "<p class='ok'>None found.</p>" }
    $data | Select-Object $props | ConvertTo-Html -Fragment
}

$html = @"
<html><head><meta charset='utf-8'>$style</head><body>
<h1>GPO Inventory &mdash; $domain</h1>
<p class='muted'>Generated $(Get-Date)</p>
$cards
<h2>All GPOs</h2>
$mainTable
<h2 class='flag'>Unlinked GPOs (candidates for cleanup)</h2>
$(Flag-Table $unlinked 'Name','Status','SettingsState','Modified')
<h2 class='flag'>Empty GPOs (no settings configured)</h2>
$(Flag-Table $empty 'Name','LinkedTo','Modified')
<h2 class='flag'>GPOs linked at the domain root</h2>
$(Flag-Table $rootLinked 'Name','SettingsState','SecurityFilter')
<h2 class='flag'>Partially disabled GPOs</h2>
$(Flag-Table $halfOff 'Name','Status','LinkedTo')
<p class='muted'>CSV: $csvPath</p>
</body></html>
"@

$htmlPath = Join-Path $OutputFolder "GPO-Inventory-$stamp.html"
$html | Out-File -FilePath $htmlPath -Encoding UTF8

Write-Host ""
Write-Host "Report written:" -ForegroundColor Green
Write-Host "  HTML : $htmlPath"
Write-Host "  CSV  : $csvPath"
Write-Host ""
Write-Host ("Totals - GPOs:{0}  Unlinked:{1}  Empty:{2}  RootLinked:{3}  PartiallyDisabled:{4}" -f `
    $rows.Count, $unlinked.Count, $empty.Count, $rootLinked.Count, $halfOff.Count) -ForegroundColor Cyan
