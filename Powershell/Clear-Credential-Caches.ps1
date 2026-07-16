<#
.SYNOPSIS
    Clears credential caches on the local machine:
      1. Sets cached domain logons to 0 (and optionally purges existing verifiers).
      2. Deletes all stored credentials from Credential Manager.
      3. Purges Kerberos tickets from every logon session.

    Handy for resetting a box between CTF rounds. Run ELEVATED.

.PARAMETER PurgeCachedVerifiers
    Also delete the existing MSCACHEv2 verifiers under HKLM\SECURITY\Cache.
    Requires SYSTEM rights, so this re-launches the delete step via a scheduled
    task running as SYSTEM. Off by default (setting the count to 0 stops new
    caching; existing entries age out or can be force-purged with this switch).

.EXAMPLE
    .\50-Clear-Credential-Caches.ps1 -WhatIf
    .\50-Clear-Credential-Caches.ps1
    .\50-Clear-Credential-Caches.ps1 -PurgeCachedVerifiers
#>

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [switch] $PurgeCachedVerifiers
)

$ErrorActionPreference = "Stop"

function Assert-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p  = New-Object Security.Principal.WindowsPrincipal($id)
    if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "Run this from an elevated (Administrator) PowerShell session."
    }
}
Assert-Admin

# --- 1. Cached domain logons -> 0 ----------------------------------------
$winlogon = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
if ($PSCmdlet.ShouldProcess("CachedLogonsCount", "Set to 0")) {
    Set-ItemProperty -Path $winlogon -Name CachedLogonsCount -Value "0" -Type String
    Write-Host "CachedLogonsCount set to 0 (no new domain logons will be cached)." -ForegroundColor Green
}

# Optional: force-purge the existing cached verifiers (needs SYSTEM).
if ($PurgeCachedVerifiers) {
    if ($PSCmdlet.ShouldProcess("HKLM\SECURITY\Cache NL`$1..NL`$10", "Delete cached verifiers as SYSTEM")) {
        $cmd = @'
$k = "HKLM:\SECURITY\Cache"
1..10 | ForEach-Object {
    $v = "NL`$$_"
    try { Remove-ItemProperty -Path $k -Name $v -ErrorAction Stop } catch {}
}
'@
        $b64  = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))
        $task = "ClearMSCache_$([guid]::NewGuid().ToString('N').Substring(0,8))"
        # Run the delete as SYSTEM (only SYSTEM can write under HKLM\SECURITY).
        schtasks /Create /TN $task /TR "powershell.exe -NoProfile -EncodedCommand $b64" /SC ONCE /ST 00:00 /RU SYSTEM /RL HIGHEST /F | Out-Null
        schtasks /Run /TN $task | Out-Null
        Start-Sleep -Seconds 3
        schtasks /Delete /TN $task /F | Out-Null
        Write-Host "Requested SYSTEM purge of cached verifiers (HKLM\SECURITY\Cache)." -ForegroundColor Green
    }
}

# --- 2. Clear Credential Manager -----------------------------------------
# cmdkey operates on the CURRENT user's credential store.
$stored = cmdkey /list | Select-String '^\s*Target:\s*(.+)$' | ForEach-Object { $_.Matches[0].Groups[1].Value.Trim() }
if ($stored) {
    foreach ($t in $stored) {
        if ($PSCmdlet.ShouldProcess($t, "Delete stored credential")) {
            cmdkey /delete:$t | Out-Null
            Write-Host "  deleted cred: $t" -ForegroundColor Green
        }
    }
    Write-Host "Cleared $($stored.Count) stored credential(s) for $env:USERNAME." -ForegroundColor Green
} else {
    Write-Host "No stored credentials found for $env:USERNAME." -ForegroundColor DarkGray
}
Write-Host "  (cmdkey clears the current user's vault only - run per-user for others.)" -ForegroundColor DarkGray

# --- 3. Purge Kerberos tickets from every logon session ------------------
if ($PSCmdlet.ShouldProcess("all logon sessions", "Purge Kerberos tickets")) {
    klist purge | Out-Null   # current session
    $sessionText = (klist sessions) -join "`n"
    $luids = [regex]::Matches($sessionText, '0:0x([0-9a-fA-F]+)') |
        ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique
    $count = 0
    foreach ($luid in $luids) {
        try { klist -li 0x$luid purge | Out-Null; $count++ } catch {}
    }
    Write-Host "Purged Kerberos tickets across $count logon session(s)." -ForegroundColor Green
}

Write-Host ""
Write-Host "Done. Cache count zeroed, stored creds cleared, Kerberos tickets purged." -ForegroundColor Cyan
Write-Host "Note: credentials already live in active LSASS sessions clear on logoff/reboot." -ForegroundColor DarkGray
