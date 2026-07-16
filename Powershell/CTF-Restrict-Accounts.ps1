<#
.SYNOPSIS
    CTF helper: dump all AD users, then force "smart card required for interactive
    logon" and restricted logon hours on every account except the ones you exclude.

.DESCRIPTION
    Two modes:

      APPLY (default)
        1. Dumps all user accounts to a CSV.
        2. Backs up each user's current SmartcardLogonRequired flag and logonHours
           so the change is fully reversible.
        3. Prompts you to pick the account(s) to LEAVE ALONE (e.g. your game-master
           / admin account). Everyone else gets restricted.
        4. Sets SmartcardLogonRequired = $true and writes a logonHours mask that
           only permits the days/hours you specify.

      RESTORE
        Reverts SmartcardLogonRequired and logonHours for every user listed in a
        backup CSV produced by a previous APPLY run:
            .\20-CTF-Restrict-Accounts.ps1 -RestoreFrom "C:\...\CTF-Backup-xxxx.csv"

    Safety:
      * Built-in Administrator, krbtgt, and the account running the script are
        excluded automatically and cannot be selected for restriction.
      * Supports -WhatIf on every write.
      * Backup CSV is written BEFORE any change.

    WARNING: SmartcardLogonRequired blocks interactive PASSWORD logon. Without a
    working smart-card/PKI setup, affected users cannot log on interactively at
    all - which is usually the intent for a CTF, but make sure your excluded
    account is one you can still get into.

.PARAMETER AllowedDays
    Days interactive logon is permitted (default Mon-Fri). Sun,Mon,Tue,Wed,Thu,Fri,Sat.

.PARAMETER StartHour / EndHour
    Local-time window logon is permitted, 0-24 (default 08:00-18:00).

.PARAMETER SearchBase
    Optional OU distinguished name to limit scope. Defaults to whole domain.

.EXAMPLE
    .\20-CTF-Restrict-Accounts.ps1 -WhatIf
    .\20-CTF-Restrict-Accounts.ps1 -AllowedDays Mon,Tue,Wed,Thu,Fri -StartHour 9 -EndHour 17
    .\20-CTF-Restrict-Accounts.ps1 -RestoreFrom .\CTF-Backup-20260708-120000.csv
#>

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [ValidateSet('Sun','Mon','Tue','Wed','Thu','Fri','Sat')]
    [string[]] $AllowedDays = @('Mon','Tue','Wed','Thu','Fri'),

    [ValidateRange(0,24)] [int] $StartHour = 8,
    [ValidateRange(0,24)] [int] $EndHour   = 18,

    [string] $SearchBase,
    [string] $OutputFolder = "$env:USERPROFILE\Desktop\CTF",
    [string] $RestoreFrom
)

$ErrorActionPreference = "Stop"
Import-Module ActiveDirectory

$null  = New-Item -ItemType Directory -Path $OutputFolder -Force
$stamp = Get-Date -Format "yyyyMMdd-HHmmss"

# Accounts that must never be modified.
$neverTouch = @('Administrator','krbtgt','Guest', $env:USERNAME) | Sort-Object -Unique

# =========================================================================
#  Build a logonHours byte array (21 bytes = 168 hours, Sunday 00:00 first).
#  AD stores logonHours in UTC; ADUC displays it in local time. We take the
#  requested LOCAL window and shift it by the machine's UTC offset so the
#  stored mask displays as intended.
# =========================================================================
function New-LogonHoursMask {
    param([string[]] $Days, [int] $Start, [int] $End)

    $dayIndex = @{ Sun=0; Mon=1; Tue=2; Wed=3; Thu=4; Fri=5; Sat=6 }
    $offset   = [int][System.TimeZoneInfo]::Local.GetUtcOffset((Get-Date)).TotalHours

    # 168 slots of local time -> mark allowed hours.
    $localAllowed = New-Object 'bool[]' 168
    foreach ($d in $Days) {
        $base = $dayIndex[$d] * 24
        for ($h = $Start; $h -lt $End; $h++) {
            $localAllowed[$base + ($h % 24)] = $true
        }
    }

    # Convert local-allowed slots to UTC slots: utc = local - offset (wrap week).
    $utcAllowed = New-Object 'bool[]' 168
    for ($i = 0; $i -lt 168; $i++) {
        if ($localAllowed[$i]) {
            $u = (($i - $offset) % 168 + 168) % 168
            $utcAllowed[$u] = $true
        }
    }

    # Pack into 21 bytes, LSB-first within each byte.
    $bytes = New-Object 'byte[]' 21
    for ($i = 0; $i -lt 168; $i++) {
        if ($utcAllowed[$i]) {
            $byte = [math]::Floor($i / 8)
            $bit  = $i % 8
            $bytes[$byte] = $bytes[$byte] -bor (1 -shl $bit)
        }
    }
    return ,$bytes
}

# =========================================================================
#  RESTORE MODE
# =========================================================================
if ($RestoreFrom) {
    if (-not (Test-Path $RestoreFrom)) { throw "Backup file not found: $RestoreFrom" }
    Write-Host "Restoring from $RestoreFrom ..." -ForegroundColor Cyan
    $backup = Import-Csv $RestoreFrom
    foreach ($row in $backup) {
        $sam = $row.SamAccountName
        if ($PSCmdlet.ShouldProcess($sam, "Restore SmartcardLogonRequired + logonHours")) {
            $sc = [bool]::Parse($row.SmartcardLogonRequired)
            Set-ADUser -Identity $sam -SmartcardLogonRequired $sc

            if ([string]::IsNullOrWhiteSpace($row.LogonHoursHex)) {
                # Originally unrestricted -> clear the attribute.
                Set-ADUser -Identity $sam -Clear logonHours
            } else {
                $bytes = [byte[]]($row.LogonHoursHex -split ',' | ForEach-Object { [byte]("0x$_") })
                Set-ADUser -Identity $sam -Replace @{ logonHours = $bytes }
            }
            Write-Host "  restored: $sam" -ForegroundColor Green
        }
    }
    Write-Host "Restore complete." -ForegroundColor Cyan
    return
}

# =========================================================================
#  APPLY MODE
# =========================================================================
$getParams = @{ Filter = '*'; Properties = 'SmartcardLogonRequired','logonHours','Enabled','LastLogonDate','Description' }
if ($SearchBase) { $getParams['SearchBase'] = $SearchBase }
$users = Get-ADUser @getParams | Sort-Object SamAccountName

# --- 1. Dump all users to CSV -------------------------------------------
$dumpPath = Join-Path $OutputFolder "AD-Users-$stamp.csv"
$users | Select-Object SamAccountName, Name, Enabled, DistinguishedName,
    SmartcardLogonRequired, LastLogonDate, Description |
    Export-Csv -Path $dumpPath -NoTypeInformation -Encoding UTF8
Write-Host "Dumped $($users.Count) users to $dumpPath" -ForegroundColor Green

# --- 2. Back up current values (reversible) ------------------------------
$backupPath = Join-Path $OutputFolder "CTF-Backup-$stamp.csv"
$users | ForEach-Object {
    $hex = if ($_.logonHours) { ($_.logonHours | ForEach-Object { $_.ToString('X2') }) -join ',' } else { '' }
    [pscustomobject]@{
        SamAccountName         = $_.SamAccountName
        SmartcardLogonRequired = [bool]$_.SmartcardLogonRequired
        LogonHoursHex          = $hex
    }
} | Export-Csv -Path $backupPath -NoTypeInformation -Encoding UTF8
Write-Host "Backed up current settings to $backupPath (use -RestoreFrom to undo)" -ForegroundColor Green

# --- 3. Choose which account(s) to EXCLUDE -------------------------------
$selectable = $users | Where-Object { $neverTouch -notcontains $_.SamAccountName }

Write-Host ""
Write-Host "Select the account(s) to LEAVE UNRESTRICTED (your game-master account)." -ForegroundColor Cyan
Write-Host "(Administrator, krbtgt, Guest and '$env:USERNAME' are always left alone.)" -ForegroundColor DarkGray

$excluded = @()
$ogv = Get-Command Out-GridView -ErrorAction SilentlyContinue
if ($ogv) {
    $picked = $selectable |
        Select-Object SamAccountName, Name, Enabled, LastLogonDate |
        Out-GridView -Title "Pick account(s) to EXCLUDE from restriction (Ctrl-click for multiple), then OK" -PassThru
    $excluded = $picked.SamAccountName
} else {
    # Text fallback (Server Core / no GUI).
    $i = 0
    $indexed = $selectable | ForEach-Object { $i++; [pscustomobject]@{ N=$i; Sam=$_.SamAccountName; Name=$_.Name } }
    $indexed | Format-Table N, Sam, Name -AutoSize | Out-Host
    $entry = Read-Host "Enter the number(s) to EXCLUDE, comma-separated (blank = none)"
    if ($entry.Trim()) {
        $nums = $entry -split ',' | ForEach-Object { $_.Trim() }
        $excluded = ($indexed | Where-Object { $nums -contains "$($_.N)" }).Sam
    }
}

$excluded = @($excluded) + $neverTouch | Sort-Object -Unique
Write-Host ""
Write-Host "Excluded (unchanged): $($excluded -join ', ')" -ForegroundColor Yellow

$targets = $users | Where-Object { $excluded -notcontains $_.SamAccountName }
if (-not $targets) { Write-Host "No target accounts remain. Nothing to do." -ForegroundColor Green; return }

Write-Host "Will restrict $($targets.Count) account(s): smart card required + logon hours" -ForegroundColor Cyan
Write-Host ("Allowed window: {0}  {1:00}:00-{2:00}:00 local time" -f ($AllowedDays -join ','), $StartHour, $EndHour) -ForegroundColor Cyan

# --- 4. Apply ------------------------------------------------------------
$mask = New-LogonHoursMask -Days $AllowedDays -Start $StartHour -End $EndHour

foreach ($u in $targets) {
    if ($PSCmdlet.ShouldProcess($u.SamAccountName, "SmartcardLogonRequired=`$true + restricted logonHours")) {
        Set-ADUser -Identity $u.SamAccountName -SmartcardLogonRequired $true
        Set-ADUser -Identity $u.SamAccountName -Replace @{ logonHours = $mask }
        Write-Host "  restricted: $($u.SamAccountName)" -ForegroundColor Green
    }
}

Write-Host ""
Write-Host "Done. $($targets.Count) accounts restricted." -ForegroundColor Cyan
Write-Host "To undo everything:  .\20-CTF-Restrict-Accounts.ps1 -RestoreFrom `"$backupPath`"" -ForegroundColor Yellow
