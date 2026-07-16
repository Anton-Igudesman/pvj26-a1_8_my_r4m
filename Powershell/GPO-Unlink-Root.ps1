<#
.SYNOPSIS
    Removes non-essential GPO links from the domain root.

.DESCRIPTION
    Cleans up the domain root (DC=...) by unlinking every GPO EXCEPT the two
    that legitimately belong there:
        - Default Domain Policy
        - Default Domain Controllers Policy   (linked at the DC OU, never touched)

    It does NOT delete any GPO. Links are removed only; the GPOs and their
    settings stay intact and can be re-linked to the correct OU instead.

    Safe by default:
      * Backs up all GPOs first.
      * Runs as a PREVIEW unless you pass -Execute.
      * Honors -WhatIf.
      * You can protect extra GPOs by name with -Keep.

.EXAMPLE
    .\12-GPO-Unlink-Root.ps1                    # preview only, changes nothing
    .\12-GPO-Unlink-Root.ps1 -Execute           # actually unlink
    .\12-GPO-Unlink-Root.ps1 -Execute -Keep 'Lab-Security-Baseline','MyImportantGPO'
#>

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [string[]] $Keep = @(),
    [string]   $BackupFolder = "$env:USERPROFILE\Desktop\GPO-Backups",
    [switch]   $Execute
)

$ErrorActionPreference = "Stop"
Import-Module GroupPolicy
Import-Module ActiveDirectory

$rootDN = (Get-ADDomain).DistinguishedName

# GPOs that must never be unlinked from the root.
$protected = @("Default Domain Policy") + $Keep
Write-Host "Protected (will NOT be unlinked): $($protected -join ', ')" -ForegroundColor Cyan

# --- Enumerate what is currently linked at the root ----------------------
$inheritance = Get-GPInheritance -Target $rootDN
$rootLinks   = $inheritance.GpoLinks    # only links AT the root, not inherited

if (-not $rootLinks) {
    Write-Host "No GPO links found at the domain root. Nothing to do." -ForegroundColor Green
    return
}

$toUnlink = $rootLinks | Where-Object { $protected -notcontains $_.DisplayName }

Write-Host ""
Write-Host "GPOs linked at domain root ($rootDN):" -ForegroundColor Cyan
foreach ($l in $rootLinks) {
    $mark = if ($protected -contains $l.DisplayName) { "[KEEP]  " } else { "[UNLINK]" }
    $col  = if ($protected -contains $l.DisplayName) { "Green" } else { "Yellow" }
    Write-Host ("  $mark {0}  (enabled={1}, enforced={2})" -f $l.DisplayName, $l.Enabled, $l.Enforced) -ForegroundColor $col
}

if (-not $toUnlink) {
    Write-Host "`nEverything at the root is protected. Nothing to unlink." -ForegroundColor Green
    return
}

# --- Preview vs execute ---------------------------------------------------
if (-not $Execute) {
    Write-Host ""
    Write-Host "PREVIEW ONLY - no changes made. Re-run with -Execute to unlink the above." -ForegroundColor Magenta
    return
}

# --- Back up before touching anything ------------------------------------
$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$dest  = Join-Path $BackupFolder $stamp
if ($PSCmdlet.ShouldProcess("all GPOs", "Back up to $dest")) {
    $null = New-Item -ItemType Directory -Path $dest -Force
    Backup-GPO -All -Path $dest | Out-Null
    Write-Host "Backed up all GPOs to $dest" -ForegroundColor Green
}

# --- Unlink ---------------------------------------------------------------
foreach ($l in $toUnlink) {
    if ($PSCmdlet.ShouldProcess("$($l.DisplayName) @ root", "Remove link")) {
        Remove-GPLink -Name $l.DisplayName -Target $rootDN | Out-Null
        Write-Host "  unlinked: $($l.DisplayName)" -ForegroundColor Green
    }
}

Write-Host ""
Write-Host "Done. Unlinked $($toUnlink.Count) GPO(s) from the root. GPOs themselves are intact." -ForegroundColor Cyan
Write-Host "Re-link any of them to the correct OU with:  New-GPLink -Name '<name>' -Target '<OU DN>'" -ForegroundColor DarkGray
