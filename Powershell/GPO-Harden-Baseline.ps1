<#
.SYNOPSIS
    Creates a hardened security-baseline GPO with best-practice settings.

.DESCRIPTION
    Non-destructive by default: it backs up EVERY existing GPO first, then
    creates (or updates) a single new GPO named 'Lab-Security-Baseline' and
    writes well-known registry-based hardening settings into it. Your existing
    GPOs are not modified.

    The new GPO is NOT linked automatically. Review it, then link it where you
    want (typically the domain root for machine-wide settings) with:
        New-GPLink -Name 'Lab-Security-Baseline' -Target (Get-ADDomain).DistinguishedName

    Optionally (-ApplyPasswordPolicy) it also tightens the domain password and
    lockout policy via the fine-grained default policy.

    Group lockdown (on by default):
      * -RestrictLocalAdmins  Restricted Groups setting forcing local
        Administrators to the built-in RID-500 account only (strips rogue local
        admins on every refresh). -KeepDomainAdmins $true also retains Domain
        Admins for management; default is RID 500 ONLY.
      * -ProtectedUsers       SamAccountNames to add to the 'Protected Users'
        group (Kerberos-only, no NTLM, no cached logon).

    Supports -WhatIf on every change.

.EXAMPLE
    .\11-GPO-Harden-Baseline.ps1 -WhatIf          # preview everything
    .\11-GPO-Harden-Baseline.ps1                  # baseline + local-admin lockdown
    .\11-GPO-Harden-Baseline.ps1 -KeepDomainAdmins $true
    .\11-GPO-Harden-Baseline.ps1 -ProtectedUsers gamemaster,daadmin
    .\11-GPO-Harden-Baseline.ps1 -RestrictLocalAdmins $false   # skip group lockdown
#>

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [string]   $GpoName       = "Lab-Security-Baseline",
    [string]   $BackupFolder  = "$env:USERPROFILE\Desktop\GPO-Backups",
    [switch]   $ApplyPasswordPolicy,

    # Restricted Groups: force local Administrators to the built-in RID-500 account only.
    [bool]     $RestrictLocalAdmins = $true,
    # Keep Domain Admins as local admins too (safer for management). $false = RID 500 ONLY.
    [bool]     $KeepDomainAdmins    = $false,

    # Accounts (SamAccountNames) to add to the built-in 'Protected Users' group.
    [string[]] $ProtectedUsers      = @()
)

$ErrorActionPreference = "Stop"
Import-Module GroupPolicy
Import-Module ActiveDirectory

# --- 1. Back up every existing GPO first ---------------------------------
$stamp   = Get-Date -Format "yyyyMMdd-HHmmss"
$dest    = Join-Path $BackupFolder $stamp
if ($PSCmdlet.ShouldProcess("all GPOs", "Back up to $dest")) {
    $null = New-Item -ItemType Directory -Path $dest -Force
    Backup-GPO -All -Path $dest | Out-Null
    Write-Host "Backed up all GPOs to $dest" -ForegroundColor Green
}

# --- 2. Ensure the baseline GPO exists -----------------------------------
$gpo = Get-GPO -Name $GpoName -ErrorAction SilentlyContinue
if (-not $gpo) {
    if ($PSCmdlet.ShouldProcess($GpoName, "Create GPO")) {
        $gpo = New-GPO -Name $GpoName -Comment "Lab security baseline (created $stamp)"
        Write-Host "Created GPO '$GpoName'" -ForegroundColor Green
    }
} else {
    Write-Host "GPO '$GpoName' already exists - updating settings." -ForegroundColor DarkGray
}

# --- 3. Best-practice registry settings ----------------------------------
# Each entry: Key, ValueName, Type, Value, and a short reason.
$settings = @(
    # --- SMB / network ---
    @{K='HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters';      V='SMB1';                     T='DWord'; D=0;   Why='Disable SMBv1 server'}
    @{K='HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters';      V='RequireSecuritySignature'; T='DWord'; D=1;   Why='Require SMB signing (server)'}
    @{K='HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'; V='RequireSecuritySignature'; T='DWord'; D=1;   Why='Require SMB signing (client)'}
    # --- Credential / LSA protection ---
    @{K='HKLM\SYSTEM\CurrentControlSet\Control\Lsa';                           V='NoLMHash';                 T='DWord'; D=1;   Why='Do not store LM hashes'}
    @{K='HKLM\SYSTEM\CurrentControlSet\Control\Lsa';                           V='RunAsPPL';                 T='DWord'; D=1;   Why='LSASS runs as protected process'}
    @{K='HKLM\SYSTEM\CurrentControlSet\Control\Lsa';                           V='RestrictAnonymous';        T='DWord'; D=1;   Why='Restrict anonymous enumeration'}
    @{K='HKLM\SYSTEM\CurrentControlSet\Control\Lsa';                           V='RestrictAnonymousSAM';     T='DWord'; D=1;   Why='Restrict anonymous SAM access'}
    @{K='HKLM\SYSTEM\CurrentControlSet\Control\Lsa';                           V='EveryoneIncludesAnonymous';T='DWord'; D=0;   Why='Anonymous not in Everyone'}
    @{K='HKLM\SYSTEM\CurrentControlSet\Control\Lsa';                           V='LmCompatibilityLevel';     T='DWord'; D=5;   Why='NTLMv2 only, refuse LM/NTLM'}
    @{K='HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest';     V='UseLogonCredential';       T='DWord'; D=0;   Why='No cleartext creds in WDigest'}
    # --- UAC ---
    @{K='HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System';      V='EnableLUA';                T='DWord'; D=1;   Why='UAC enabled'}
    @{K='HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System';      V='ConsentPromptBehaviorAdmin';T='DWord';D=2;   Why='UAC: prompt on secure desktop'}
    @{K='HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System';      V='FilterAdministratorToken'; T='DWord'; D=1;   Why='Admin Approval Mode for built-in admin'}
    # --- Name resolution poisoning ---
    @{K='HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient';               V='EnableMulticast';          T='DWord'; D=0;   Why='Disable LLMNR'}
    # --- Autorun / removable media ---
    @{K='HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer';    V='NoDriveTypeAutoRun';       T='DWord'; D=255; Why='Disable AutoRun on all drives'}
    # --- Interactive logon ---
    @{K='HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System';      V='InactivityTimeoutSecs';    T='DWord'; D=900; Why='Lock screen after 15 min idle'}
    @{K='HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System';      V='DontDisplayLastUserName';  T='DWord'; D=1;   Why='Hide last signed-in user'}
)

if ($gpo) {
    foreach ($s in $settings) {
        $target = "$($s.V) in $($s.K)  [$($s.Why)]"
        if ($PSCmdlet.ShouldProcess($target, "Set to $($s.D)")) {
            Set-GPRegistryValue -Name $GpoName -Key $s.K -ValueName $s.V `
                -Type $s.T -Value $s.D | Out-Null
            Write-Host ("  set  {0,-28} = {1,-4}  {2}" -f $s.V, $s.D, $s.Why) -ForegroundColor Green
        }
    }
}

# --- 4. Optional: domain password & lockout policy -----------------------
if ($ApplyPasswordPolicy) {
    if ($PSCmdlet.ShouldProcess("Default Domain Password Policy", "Apply best-practice values")) {
        Set-ADDefaultDomainPasswordPolicy -Identity (Get-ADDomain).DistinguishedName `
            -MinPasswordLength 14 `
            -PasswordHistoryCount 24 `
            -MaxPasswordAge (New-TimeSpan -Days 365) `
            -MinPasswordAge (New-TimeSpan -Days 1) `
            -ComplexityEnabled $true `
            -LockoutThreshold 10 `
            -LockoutDuration (New-TimeSpan -Minutes 15) `
            -LockoutObservationWindow (New-TimeSpan -Minutes 15)
        Write-Host "Applied hardened password/lockout policy to the domain." -ForegroundColor Green
    }
}

# --- 5. Restricted Groups: local Administrators = built-in RID 500 -------
# Enforced via the GPO's GptTmpl.inf [Group Membership] section. On each refresh
# the local Administrators group is rewritten to exactly this membership, so any
# rogue local admins added by an attacker are stripped back out.
if ($RestrictLocalAdmins -and $gpo) {
    $domainSid = (Get-ADDomain).DomainSID.Value
    $adminSid  = "$domainSid-500"      # built-in Administrator
    $daSid     = "$domainSid-512"      # Domain Admins

    # Members that should remain in local Administrators (S-1-5-32-544).
    $members = @("*$adminSid")
    if ($KeepDomainAdmins) { $members += "*$daSid" }
    $memberLine = $members -join ','

    $gpoAd      = Get-ADObject -Identity $gpo.Path -Properties gPCFileSysPath, gPCMachineExtensionNames, versionNumber
    $secEditDir = Join-Path $gpoAd.gPCFileSysPath "Machine\Microsoft\Windows NT\SecEdit"
    $infPath    = Join-Path $secEditDir "GptTmpl.inf"

    # S-1-5-32-544 = built-in Administrators local group.
    $infBody = @"
[Unicode]
Unicode=yes
[Version]
signature="`$CHICAGO`$"
Revision=1
[Group Membership]
*S-1-5-32-544__Memberof =
*S-1-5-32-544__Members = $memberLine
"@

    if ($PSCmdlet.ShouldProcess($infPath, "Restrict local Administrators to $memberLine")) {
        $null = New-Item -ItemType Directory -Path $secEditDir -Force
        $infBody | Out-File -FilePath $infPath -Encoding Unicode -Force

        # Register the Security client-side extension so the setting is processed.
        $secCseBlock = "[{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]"
        $curExt = [string]$gpoAd.gPCMachineExtensionNames
        if ($curExt -notmatch '827D319E-6EAC-11D2-A4EA-00C04F79F83A') {
            Set-ADObject -Identity $gpo.Path -Replace @{ gPCMachineExtensionNames = ($curExt + $secCseBlock) }
        }

        # Bump the computer-side version so clients reprocess.
        $ad2     = Get-ADObject -Identity $gpo.Path -Properties versionNumber, gPCFileSysPath
        $cur     = [int]$ad2.versionNumber
        $newVer  = ((($cur -shr 16) + 1) -shl 16) -bor ($cur -band 0xFFFF)
        Set-ADObject -Identity $gpo.Path -Replace @{ versionNumber = $newVer }
        "[General]`r`nVersion=$newVer" | Out-File -FilePath (Join-Path $ad2.gPCFileSysPath "gpt.ini") -Encoding ASCII -Force

        Write-Host "Restricted Groups: local Administrators enforced to $memberLine" -ForegroundColor Green
        if (-not $KeepDomainAdmins) {
            Write-Host "  WARNING: Domain Admins are NOT retained as local admins. RID 500 only." -ForegroundColor Yellow
            Write-Host "  Re-run with -KeepDomainAdmins `$true if you still need DA management access." -ForegroundColor Yellow
        }
    }
}

# --- 6. Protected Users membership ---------------------------------------
# Protected Users forces Kerberos-only auth and blocks credential caching for
# its members. Do NOT add service accounts, computer accounts, or an account you
# rely on for NTLM/console fallback - they can be locked out.
if ($ProtectedUsers.Count -gt 0) {
    foreach ($sam in $ProtectedUsers) {
        try {
            $u = Get-ADUser -Identity $sam -ErrorAction Stop
            if ($PSCmdlet.ShouldProcess($sam, "Add to Protected Users")) {
                Add-ADGroupMember -Identity "Protected Users" -Members $u -ErrorAction Stop
                Write-Host "  added to Protected Users: $sam" -ForegroundColor Green
            }
        } catch {
            Write-Host "  skipped '$sam': $($_.Exception.Message)" -ForegroundColor Yellow
        }
    }
    Write-Host "Reminder: Protected Users = no NTLM, no cached logon. Keep at least one" -ForegroundColor DarkGray
    Write-Host "emergency admin OUT of this group." -ForegroundColor DarkGray
}

Write-Host ""
Write-Host "Done. The baseline GPO is NOT linked yet." -ForegroundColor Cyan
Write-Host "Review it, then link where appropriate, e.g.:" -ForegroundColor Cyan
Write-Host "  New-GPLink -Name '$GpoName' -Target (Get-ADDomain).DistinguishedName -LinkEnabled Yes" -ForegroundColor Yellow
Write-Host ""
Write-Host "Note: user-rights, audit policy, and service settings are not registry-based" -ForegroundColor DarkGray
Write-Host "and aren't set here. For full coverage import Microsoft's Security Baselines" -ForegroundColor DarkGray
Write-Host "(Security Compliance Toolkit) and merge them into this GPO." -ForegroundColor DarkGray
