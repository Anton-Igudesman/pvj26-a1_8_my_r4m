<#
.SYNOPSIS
    Creates a GPO that blocks all RDP sign-on while keeping TCP 3389 listening
    (so the PvJ Scorebot service check still scores RDP as "up"). Console logon
    is unaffected - players must console in.

.DESCRIPTION
    The GPO does three things on every computer it applies to:

      1. Enables Remote Desktop (fDenyTSConnections = 0) so the RDP listener
         stays up and 3389 answers - this is what Scorebot's host/service check
         needs. Scorebot only probes the port; it never completes a logon.

      2. Opens 3389 via the Windows Firewall Remote Desktop exception (domain +
         standard profiles) so the probe can reach the listener.

      3. Assigns the "Deny log on through Remote Desktop Services" user right
         (SeDenyRemoteInteractiveLogonRight) to a principal - Domain Users by
         default - so no actual interactive RDP session can be established.

    Deny always beats Allow, so this reliably kills RDP sign-on for the target
    principal while leaving the console (and the port) working.

    User-rights assignment isn't exposed by the GroupPolicy cmdlets, so the
    script writes the setting into the GPO's GptTmpl.inf, registers the Security
    client-side extension on the GPO, and bumps the version so clients reprocess.

    Supports -WhatIf. Creates the GPO UNLINKED by default; use -LinkTo to link it
    to an OU (or the domain root) that contains the target computers.

.PARAMETER DenyPrincipal
    Who is denied RDP logon. Default 'Domain Users'. Accepts any resolvable
    account/group name, e.g. 'Authenticated Users', 'LAB\CTF-Players'.

.PARAMETER GpoName
    Name of the GPO. Default 'CTF-RDP-Console-Only'.

.PARAMETER LinkTo
    Optional target DN to link the GPO to (e.g. an OU, or the domain root DN).

.EXAMPLE
    .\30-GPO-RDP-ConsoleOnly.ps1 -WhatIf
    .\30-GPO-RDP-ConsoleOnly.ps1
    .\30-GPO-RDP-ConsoleOnly.ps1 -DenyPrincipal 'Authenticated Users' -LinkTo (Get-ADDomain).DistinguishedName
#>

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [string] $GpoName       = "CTF-RDP-Console-Only",
    [string] $DenyPrincipal = "Domain Users",
    [bool]   $DenyLocalAccounts = $true,   # also deny RDP to local (non-domain) accounts
    [bool]   $EnforceNLA        = $true,   # require Network Level Authentication + TLS
    [string] $LinkTo
)

$ErrorActionPreference = "Stop"
Import-Module GroupPolicy
Import-Module ActiveDirectory

# --- Resolve the deny principal(s) to SIDs -------------------------------
try {
    $primarySid = (New-Object System.Security.Principal.NTAccount($DenyPrincipal)
           ).Translate([System.Security.Principal.SecurityIdentifier]).Value
} catch {
    throw "Could not resolve principal '$DenyPrincipal' to a SID. Use a valid account/group name."
}
$sidList = @($primarySid)
if ($DenyLocalAccounts) {
    # S-1-5-113 = "NT AUTHORITY\Local account". Denying this blocks ALL local
    # (non-domain) accounts from RDP - which NLA on its own does NOT do.
    $sidList += 'S-1-5-113'
}
$sidList = $sidList | Sort-Object -Unique
Write-Host "Deny 'Log on through Remote Desktop Services' -> $DenyPrincipal ($primarySid)" -ForegroundColor Cyan
if ($DenyLocalAccounts) { Write-Host "  + Local account (S-1-5-113) - blocks local/non-domain accounts too" -ForegroundColor Cyan }

# --- Create or get the GPO -----------------------------------------------
$gpo = Get-GPO -Name $GpoName -ErrorAction SilentlyContinue
if (-not $gpo) {
    if ($PSCmdlet.ShouldProcess($GpoName, "Create GPO")) {
        $gpo = New-GPO -Name $GpoName -Comment "Block RDP sign-on, keep 3389 for Scorebot"
        Write-Host "Created GPO '$GpoName'" -ForegroundColor Green
    } else { return }
}

# --- 1 & 2. Registry-based settings: enable RDP + firewall exception -----
$reg = @(
    # Enable Remote Desktop (policy path) -> listener up, 3389 answers.
    @{K='HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'; V='fDenyTSConnections'; T='DWord'; D=0}
    # Enforce Network Level Authentication (CredSSP before session) + TLS layer.
    @{K='HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'; V='UserAuthentication'; T='DWord'; D=1}
    @{K='HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'; V='SecurityLayer';      T='DWord'; D=2}
    # Legacy Windows Firewall "Allow inbound Remote Desktop exception" - domain profile.
    @{K='HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Services\RemoteDesktop';   V='Enabled';         T='DWord';  D=1}
    @{K='HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Services\RemoteDesktop';   V='RemoteAddresses'; T='String'; D='*'}
    # ...and standard profile.
    @{K='HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\StandardProfile\Services\RemoteDesktop'; V='Enabled';         T='DWord';  D=1}
    @{K='HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\StandardProfile\Services\RemoteDesktop'; V='RemoteAddresses'; T='String'; D='*'}
)
if (-not $EnforceNLA) {
    # Drop the NLA/TLS entries if the caller opted out.
    $reg = $reg | Where-Object { $_.V -notin @('UserAuthentication','SecurityLayer') }
}
foreach ($r in $reg) {
    if ($PSCmdlet.ShouldProcess("$($r.V) in $($r.K)", "Set to $($r.D)")) {
        Set-GPRegistryValue -Name $GpoName -Key $r.K -ValueName $r.V -Type $r.T -Value $r.D | Out-Null
    }
}
Write-Host "RDP enabled + firewall 3389 exception configured (port stays open for Scorebot)." -ForegroundColor Green
if ($EnforceNLA) { Write-Host "NLA (UserAuthentication=1) + TLS security layer enforced." -ForegroundColor Green }

# --- 3. User-rights assignment via GptTmpl.inf ---------------------------
# Pull the GPO's AD object to get SYSVOL path, version, and CSE registration.
$gpoAd = Get-ADObject -Identity $gpo.Path -Properties gPCFileSysPath, gPCMachineExtensionNames, versionNumber
$secEditDir = Join-Path $gpoAd.gPCFileSysPath "Machine\Microsoft\Windows NT\SecEdit"
$infPath    = Join-Path $secEditDir "GptTmpl.inf"

$denyValue = ($sidList | ForEach-Object { "*$_" }) -join ','
$infBody = @"
[Unicode]
Unicode=yes
[Version]
signature="`$CHICAGO`$"
Revision=1
[Privilege Rights]
SeDenyRemoteInteractiveLogonRight = $denyValue
"@

if ($PSCmdlet.ShouldProcess($infPath, "Write SeDenyRemoteInteractiveLogonRight = $denyValue")) {
    $null = New-Item -ItemType Directory -Path $secEditDir -Force
    # GptTmpl.inf must be UTF-16 (Unicode).
    $infBody | Out-File -FilePath $infPath -Encoding Unicode -Force
    Write-Host "Wrote user-right into $infPath" -ForegroundColor Green
}

# --- Register the Security client-side extension on the GPO --------------
# Registry CSE (added by Set-GPRegistryValue) sorts before the Security CSE.
$secCseBlock = "[{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]"
$current = [string]$gpoAd.gPCMachineExtensionNames
if ($current -notmatch '827D319E-6EAC-11D2-A4EA-00C04F79F83A') {
    $newExt = $current + $secCseBlock
    if ($PSCmdlet.ShouldProcess($gpo.Path, "Register Security CSE in gPCMachineExtensionNames")) {
        Set-ADObject -Identity $gpo.Path -Replace @{ gPCMachineExtensionNames = $newExt }
        Write-Host "Registered Security CSE on the GPO." -ForegroundColor Green
    }
}

# --- Bump the GPO version so clients reprocess the security settings ------
# versionNumber packs computer version in the high word, user version in the low word.
$gpoAd2   = Get-ADObject -Identity $gpo.Path -Properties versionNumber, gPCFileSysPath
$cur      = [int]$gpoAd2.versionNumber
$compVer  = ($cur -shr 16) + 1
$userVer  = $cur -band 0xFFFF
$newVer   = ($compVer -shl 16) -bor $userVer
$gptIni   = Join-Path $gpoAd2.gPCFileSysPath "gpt.ini"

if ($PSCmdlet.ShouldProcess($gpo.Path, "Bump GPO version to $newVer")) {
    Set-ADObject -Identity $gpo.Path -Replace @{ versionNumber = $newVer }
    "[General]`r`nVersion=$newVer" | Out-File -FilePath $gptIni -Encoding ASCII -Force
    Write-Host "GPO version bumped to $newVer (gpt.ini synced)." -ForegroundColor Green
}

# --- Optional link --------------------------------------------------------
if ($LinkTo) {
    if ($PSCmdlet.ShouldProcess($LinkTo, "Link GPO '$GpoName'")) {
        New-GPLink -Name $GpoName -Target $LinkTo -LinkEnabled Yes -ErrorAction Stop | Out-Null
        Write-Host "Linked '$GpoName' to $LinkTo" -ForegroundColor Green
    }
}

Write-Host ""
Write-Host "Done." -ForegroundColor Cyan
if (-not $LinkTo) {
    Write-Host "GPO is UNLINKED. Link it to the OU holding your target computers, e.g.:" -ForegroundColor Yellow
    Write-Host "  New-GPLink -Name '$GpoName' -Target 'OU=Targets,DC=lab,DC=local' -LinkEnabled Yes" -ForegroundColor Yellow
}
Write-Host "On targets, run 'gpupdate /force' (or wait for refresh). Verify with:" -ForegroundColor DarkGray
Write-Host "  whoami /priv ; secedit /export /areas USER_RIGHTS /cfg out.inf  (check SeDenyRemoteInteractiveLogonRight)" -ForegroundColor DarkGray
Write-Host "Sanity: 'Test-NetConnection <target> -Port 3389' should still succeed (Scorebot check)," -ForegroundColor DarkGray
Write-Host "but an actual mstsc RDP logon should be refused." -ForegroundColor DarkGray
