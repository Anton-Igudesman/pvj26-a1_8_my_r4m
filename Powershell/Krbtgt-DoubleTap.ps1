<#
.SYNOPSIS
    "Double-tap" the krbtgt account: reset its password twice (with replication
    and a wait in between) to invalidate all existing Kerberos TGTs, including
    forged Golden Tickets.

.DESCRIPTION
    krbtgt keeps its current AND previous password, so a single reset does NOT
    invalidate tickets signed with the prior key - you must reset twice. But the
    first reset must fully replicate to every DC before the second, or Kerberos
    breaks across the domain (one DC has the new key, another the old).

    This script:
      1. Resets krbtgt to a random 32-char password.
      2. Forces replication to every writable DC and verifies convergence.
      3. Waits -MinutesBetweenResets (default 10) so tickets settle / replicate.
      4. Resets krbtgt a second time and replicates + verifies again.

    Supports -WhatIf. Requires -Confirmed to actually run (guard against accidents).

    IMPACT: After the second reset, all existing Kerberos tickets become invalid.
    Users/services re-authenticate automatically, but expect a brief disruption.
    This is exactly what you want to evict an attacker holding forged tickets.

.PARAMETER MinutesBetweenResets
    Wait between the two resets. In a single-DC lab a few minutes is plenty. In
    multi-DC / production, Microsoft guidance is to wait longer than your maximum
    TGT lifetime (default 10 hours) so legitimate tickets renew first. Default 10.

.PARAMETER Confirmed
    Required to perform the resets. Without it (and without -WhatIf) the script
    only reports what it would do.

.EXAMPLE
    .\60-Krbtgt-DoubleTap.ps1 -WhatIf
    .\60-Krbtgt-DoubleTap.ps1 -Confirmed
    .\60-Krbtgt-DoubleTap.ps1 -Confirmed -MinutesBetweenResets 1     # lab, single DC
#>

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [int]    $MinutesBetweenResets = 10,
    [switch] $Confirmed
)

$ErrorActionPreference = "Stop"
Import-Module ActiveDirectory

# --- Guard ---------------------------------------------------------------
if (-not $Confirmed -and -not $WhatIfPreference) {
    Write-Host "This resets the krbtgt password TWICE and invalidates all Kerberos tickets." -ForegroundColor Yellow
    Write-Host "Re-run with -WhatIf to preview, or -Confirmed to proceed." -ForegroundColor Yellow
    return
}

$krbtgt = Get-ADUser -Identity krbtgt -Properties pwdLastSet, whenChanged
$dcs    = Get-ADDomainController -Filter *
$domain = (Get-ADDomain).DNSRoot
Write-Host "Domain: $domain   Writable DCs: $($dcs.Count)" -ForegroundColor Cyan
Write-Host "krbtgt last set: $([datetime]::FromFileTime($krbtgt.pwdLastSet))" -ForegroundColor Cyan

function New-RandomKrbPassword {
    # Complexity value is irrelevant (system manages the keys) but must be valid.
    $bytes = New-Object 'byte[]' 32
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    [Convert]::ToBase64String($bytes)   # ~44 chars, meets complexity
}

function Invoke-KrbtgtReset {
    param([string] $Label)

    $pwd = New-RandomKrbPassword
    if ($PSCmdlet.ShouldProcess("krbtgt", "$Label - reset password")) {
        Set-ADAccountPassword -Identity $krbtgt.DistinguishedName -Reset `
            -NewPassword (ConvertTo-SecureString $pwd -AsPlainText -Force)
        Write-Host "[$Label] krbtgt password reset." -ForegroundColor Green
    } else { return }

    # Force replication of the krbtgt object from this DC out to all others.
    $sourceDc = (Get-ADDomainController -Discover -Service PrimaryDC -ErrorAction SilentlyContinue).HostName
    if (-not $sourceDc) { $sourceDc = $env:COMPUTERNAME }
    Write-Host "[$Label] Forcing replication from $sourceDc ..." -ForegroundColor Yellow
    foreach ($dc in $dcs) {
        if ($dc.HostName -ieq [string]$sourceDc) { continue }
        try {
            Sync-ADObject -Object $krbtgt.DistinguishedName -Source $sourceDc -Destination $dc.HostName
            Write-Host "    replicated -> $($dc.HostName)" -ForegroundColor DarkGray
        } catch {
            Write-Host "    WARN could not sync to $($dc.HostName): $($_.Exception.Message)" -ForegroundColor Yellow
        }
    }

    # Verify pwdLastSet matches across all DCs (convergence check).
    Write-Host "[$Label] Verifying convergence across DCs..." -ForegroundColor Yellow
    $ref = (Get-ADUser -Identity krbtgt -Server $sourceDc -Properties pwdLastSet).pwdLastSet
    $converged = $true
    foreach ($dc in $dcs) {
        $v = (Get-ADUser -Identity krbtgt -Server $dc.HostName -Properties pwdLastSet).pwdLastSet
        $ok = ($v -eq $ref)
        if (-not $ok) { $converged = $false }
        Write-Host ("    {0}  pwdLastSet={1}  {2}" -f $dc.HostName, $v, ($(if($ok){'OK'}else{'PENDING'}))) `
            -ForegroundColor $(if($ok){'Green'}else{'Yellow'})
    }
    return $converged
}

# --- Reset #1 ------------------------------------------------------------
Write-Host ""
Write-Host "=== RESET 1 of 2 ===" -ForegroundColor Cyan
$conv1 = Invoke-KrbtgtReset -Label "Reset 1"

if ($WhatIfPreference) {
    Write-Host "`n-WhatIf: would wait $MinutesBetweenResets min, then perform Reset 2." -ForegroundColor Magenta
    return
}

if (-not $conv1) {
    Write-Host "Replication has NOT fully converged after reset 1." -ForegroundColor Red
    Write-Host "Do NOT run reset 2 until every DC shows the same pwdLastSet." -ForegroundColor Red
    Write-Host "Wait, run 'repadmin /syncall /AdeP', re-verify, then re-run for reset 2." -ForegroundColor Red
    return
}

# --- Wait ----------------------------------------------------------------
Write-Host ""
Write-Host "Waiting $MinutesBetweenResets minute(s) before reset 2..." -ForegroundColor Cyan
if ($MinutesBetweenResets -lt 10 -and $dcs.Count -gt 1) {
    Write-Host "NOTE: multi-DC domain - Microsoft guidance is to wait longer than your max" -ForegroundColor Yellow
    Write-Host "TGT lifetime (~10h) between resets in production to avoid service disruption." -ForegroundColor Yellow
}
Start-Sleep -Seconds ($MinutesBetweenResets * 60)

# --- Reset #2 ------------------------------------------------------------
Write-Host ""
Write-Host "=== RESET 2 of 2 ===" -ForegroundColor Cyan
$conv2 = Invoke-KrbtgtReset -Label "Reset 2"

Write-Host ""
if ($conv2) {
    Write-Host "Double-tap complete. All prior Kerberos tickets (incl. Golden Tickets) are now invalid." -ForegroundColor Green
} else {
    Write-Host "Reset 2 done but replication is still converging - run 'repadmin /syncall /AdeP' and re-verify." -ForegroundColor Yellow
}
Write-Host "Tip: existing sessions re-authenticate automatically; a Golden Ticket forged on the" -ForegroundColor DarkGray
Write-Host "old krbtgt hash will no longer work." -ForegroundColor DarkGray
