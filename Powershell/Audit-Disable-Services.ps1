<#
.SYNOPSIS
    Audits Windows services, flags suspicious/unauthorized ones, and (optionally)
    disables them via the registry so they cannot start.

.DESCRIPTION
    Defensive hardening / incident-response tool.

    By default the script is AUDIT-ONLY: it reports flagged services and writes a
    CSV, but changes nothing. To actually disable flagged services you must pass
    -Disable. Before disabling anything it writes a restore file recording each
    service's original registry Start value, so every change is reversible with
    -Restore.

    Detection strategies:
      * Heuristics (always on): binary in a user-writable/temp path, missing
        binary on disk, unsigned or invalid Authenticode signature, unquoted
        ImagePath containing spaces.
      * Baseline compare (optional): capture a known-good list on a clean machine
        with -CaptureBaseline, then on suspect machines pass -Baseline <file> to
        flag any service not present in that list.

    A protected list of critical Windows services and common security/EDR
    products is NEVER flagged for disabling, to avoid taking the machine or your
    own defenses offline.

.PARAMETER Disable
    Actually disable flagged services (stop them and set registry Start = 4).
    Without this switch the script only reports.

.PARAMETER Baseline
    Path to a baseline JSON produced by -CaptureBaseline. Any service not in the
    baseline is flagged as unexpected.

.PARAMETER CaptureBaseline
    Write the current set of services to a JSON baseline file and exit. Run this
    on a known-clean machine.

.PARAMETER Restore
    Path to a restore CSV (written during a -Disable run). Re-applies the original
    Start values and exits.

.PARAMETER OutputDir
    Where reports / restore files are written. Default: script directory.

.EXAMPLE
    .\Audit-Services.ps1
    Audit only. Prints flagged services and writes a CSV report.

.EXAMPLE
    .\Audit-Services.ps1 -CaptureBaseline
    Save current services as the known-good baseline.

.EXAMPLE
    .\Audit-Services.ps1 -Baseline .\services-baseline.json
    Audit using the baseline plus heuristics.

.EXAMPLE
    .\Audit-Services.ps1 -Baseline .\services-baseline.json -Disable
    Disable everything flagged (writes a restore file first).

.EXAMPLE
    .\Audit-Services.ps1 -Restore .\service-restore-20260715-101500.csv
    Undo a previous -Disable run.

.NOTES
    Run in an elevated (Administrator) PowerShell session.
    Review the report before ever using -Disable.
#>

[CmdletBinding()]
param(
    [switch]$Disable,
    [string]$Baseline,
    [switch]$CaptureBaseline,
    [string]$Restore,
    [string]$OutputDir = $PSScriptRoot
)

# ---------------------------------------------------------------------------
# Setup
# ---------------------------------------------------------------------------
$ErrorActionPreference = 'Stop'
if (-not $OutputDir) { $OutputDir = (Get-Location).Path }
if (-not (Test-Path $OutputDir)) { New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null }

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p  = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Write-Log {
    param([string]$Message, [string]$Level = 'INFO')
    $color = switch ($Level) {
        'WARN'  { 'Yellow' }
        'FLAG'  { 'Red' }
        'OK'    { 'Green' }
        default { 'Gray' }
    }
    Write-Host ("[{0}] {1}" -f $Level, $Message) -ForegroundColor $color
}

# Services that must never be auto-disabled (critical OS + common security tools).
# Matching is case-insensitive and by exact service Name.
$ProtectedServices = @(
    # Core Windows
    'RpcSs','RpcEptMapper','DcomLaunch','LSM','SamSs','EventLog','mpssvc',
    'PlugPlay','Power','ProfSvc','Schedule','Winmgmt','CryptSvc','BFE',
    'Dhcp','Dnscache','NlaSvc','netprofm','nsi','LanmanServer','LanmanWorkstation',
    'TermService','UmRdpService','W32Time','gpsvc','KeyIso','Wcmsvc','Themes',
    'ProfSvc','TrustedInstaller','msiserver','WinRM','sppsvc',
    # Microsoft Defender / security
    'WinDefend','WdNisSvc','Sense','SecurityHealthService','wscsvc','SgrmBroker',
    # Common third-party EDR/AV (extend for your environment)
    'CSFalconService','CSAgent','SentinelAgent','SentinelStaticEngine',
    'CylanceSvc','xagt','HealthService','MsMpSvc','ekrn','avp','WRSVC',
    'CarbonBlack','cbstream','TmListen','ds_agent','SAVService','SophosAgent'
)

# Path fragments that indicate a service binary living somewhere it shouldn't.
$SuspiciousPathPatterns = @(
    '\\Users\\', '\\AppData\\', '\\Temp\\', '\\Tmp\\',
    '\\Downloads\\', '\\Public\\', '\\Windows\\Temp\\',
    '\\$Recycle', '\\ProgramData\\Temp'
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
function Get-ImagePathFile {
    param([string]$ImagePath)
    if ([string]::IsNullOrWhiteSpace($ImagePath)) { return $null }
    $p = $ImagePath.Trim()
    # Strip svchost / rundll wrappers we can't resolve to a single file
    if ($p -match '^"?([A-Za-z]:\\[^"]+?\.(exe|sys|dll))"?') {
        return $Matches[1]
    }
    # Quoted path
    if ($p.StartsWith('"')) {
        $end = $p.IndexOf('"',1)
        if ($end -gt 1) { return $p.Substring(1,$end-1) }
    }
    # Unquoted: take up to first space that ends an .exe/.sys
    $token = ($p -split ' ')[0]
    return $token
}

function Get-Flags {
    param($svc)
    $flags = @()
    $img   = $svc.PathName
    $file  = Get-ImagePathFile $img

    # Unquoted ImagePath whose binary path contains a space
    # (also a service-path privilege-escalation vector).
    $trimmed = if ($img) { $img.Trim() } else { '' }
    if ($trimmed -and -not $trimmed.StartsWith('"') -and $file -and ($file -match '\s')) {
        $flags += 'UnquotedPathWithSpace'
    }

    if ($file) {
        foreach ($pat in $SuspiciousPathPatterns) {
            if ($file -match $pat) { $flags += "SuspiciousPath:$($pat.Trim('\'))"; break }
        }
        if (-not (Test-Path -LiteralPath $file)) {
            $flags += 'BinaryMissing'
        }
        else {
            try {
                $sig = Get-AuthenticodeSignature -LiteralPath $file -ErrorAction Stop
                if ($sig.Status -ne 'Valid') { $flags += "Unsigned:$($sig.Status)" }
            } catch {
                $flags += 'SignatureCheckFailed'
            }
        }
    }
    return $flags
}

function Get-ServiceInventory {
    Get-CimInstance -ClassName Win32_Service | ForEach-Object {
        [pscustomobject]@{
            Name        = $_.Name
            DisplayName = $_.DisplayName
            State       = $_.State
            StartMode   = $_.StartMode
            StartName   = $_.StartName
            PathName    = $_.PathName
            ProcessId   = $_.ProcessId
        }
    }
}

# ---------------------------------------------------------------------------
# Mode: Restore
# ---------------------------------------------------------------------------
if ($Restore) {
    if (-not (Test-Admin)) { Write-Log 'Restore requires Administrator.' 'WARN'; exit 1 }
    if (-not (Test-Path $Restore)) { Write-Log "Restore file not found: $Restore" 'WARN'; exit 1 }
    $rows = Import-Csv $Restore
    foreach ($r in $rows) {
        $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$($r.Name)"
        if (Test-Path $key) {
            Set-ItemProperty -Path $key -Name Start -Value ([int]$r.OriginalStart)
            Write-Log "Restored $($r.Name) Start=$($r.OriginalStart)" 'OK'
        } else {
            Write-Log "Service key missing, skipped: $($r.Name)" 'WARN'
        }
    }
    Write-Log 'Restore complete. A reboot may be needed for some services.' 'OK'
    exit 0
}

# ---------------------------------------------------------------------------
# Mode: Capture baseline
# ---------------------------------------------------------------------------
if ($CaptureBaseline) {
    $inv = Get-ServiceInventory
    $file = Join-Path $OutputDir "services-baseline.json"
    $inv | Select-Object Name,DisplayName,PathName | ConvertTo-Json -Depth 3 |
        Set-Content -Path $file -Encoding UTF8
    Write-Log "Baseline written: $file ($($inv.Count) services)" 'OK'
    exit 0
}

# ---------------------------------------------------------------------------
# Mode: Audit (and optionally Disable)
# ---------------------------------------------------------------------------
if (-not (Test-Admin)) {
    Write-Log 'Not running as Administrator. Audit will work but -Disable will fail.' 'WARN'
}

$baselineNames = @()
if ($Baseline) {
    if (-not (Test-Path $Baseline)) { Write-Log "Baseline not found: $Baseline" 'WARN'; exit 1 }
    $baselineNames = (Get-Content $Baseline -Raw | ConvertFrom-Json).Name
    Write-Log "Loaded baseline with $($baselineNames.Count) services." 'INFO'
}

$inventory = Get-ServiceInventory
Write-Log "Enumerated $($inventory.Count) services." 'INFO'

$results = foreach ($svc in $inventory) {
    $flags = @(Get-Flags $svc)

    if ($Baseline -and ($svc.Name -notin $baselineNames)) {
        $flags += 'NotInBaseline'
    }

    $isProtected = $ProtectedServices -contains $svc.Name
    $isFlagged   = $flags.Count -gt 0

    [pscustomobject]@{
        Name        = $svc.Name
        DisplayName = $svc.DisplayName
        State       = $svc.State
        StartMode   = $svc.StartMode
        StartName   = $svc.StartName
        PathName    = $svc.PathName
        Flags       = ($flags -join '; ')
        Flagged     = $isFlagged
        Protected   = $isProtected
        Action      = if ($isFlagged -and -not $isProtected) { 'DISABLE-CANDIDATE' }
                      elseif ($isFlagged -and $isProtected)  { 'FLAGGED-BUT-PROTECTED' }
                      else { 'OK' }
    }
}

# Report
$report = Join-Path $OutputDir "service-audit-$stamp.csv"
$results | Sort-Object Action, Name | Export-Csv -Path $report -NoTypeInformation -Encoding UTF8

$candidates = $results | Where-Object { $_.Action -eq 'DISABLE-CANDIDATE' }
$protectedHits = $results | Where-Object { $_.Action -eq 'FLAGGED-BUT-PROTECTED' }

Write-Host ''
Write-Log "Full report written to: $report" 'OK'
Write-Log "$($candidates.Count) disable candidate(s), $($protectedHits.Count) flagged-but-protected." 'INFO'
Write-Host ''

if ($candidates) {
    Write-Log '--- DISABLE CANDIDATES ---' 'FLAG'
    $candidates | Format-Table Name, State, StartMode, Flags, PathName -AutoSize | Out-String | Write-Host
}
if ($protectedHits) {
    Write-Log '--- FLAGGED BUT PROTECTED (will NOT be disabled) ---' 'WARN'
    $protectedHits | Format-Table Name, Flags -AutoSize | Out-String | Write-Host
}

# ---------------------------------------------------------------------------
# Disable
# ---------------------------------------------------------------------------
if (-not $Disable) {
    Write-Host ''
    Write-Log 'Audit-only run. Re-run with -Disable to act on the candidates above.' 'INFO'
    exit 0
}

if (-not (Test-Admin)) { Write-Log 'Administrator required to disable services.' 'WARN'; exit 1 }
if (-not $candidates)  { Write-Log 'Nothing to disable.' 'OK'; exit 0 }

Write-Host ''
Write-Log "About to disable $($candidates.Count) service(s). Review the list above." 'FLAG'
$confirm = Read-Host "Type YES to proceed"
if ($confirm -ne 'YES') { Write-Log 'Aborted by user.' 'WARN'; exit 0 }

# Write restore file first
$restoreFile = Join-Path $OutputDir "service-restore-$stamp.csv"
$restoreRows = foreach ($c in $candidates) {
    $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$($c.Name)"
    $orig = if (Test-Path $key) { (Get-ItemProperty $key -Name Start -ErrorAction SilentlyContinue).Start } else { $null }
    [pscustomobject]@{ Name = $c.Name; OriginalStart = $orig }
}
$restoreRows | Export-Csv -Path $restoreFile -NoTypeInformation -Encoding UTF8
Write-Log "Restore file written: $restoreFile" 'OK'

foreach ($c in $candidates) {
    try {
        # Stop if running
        $s = Get-Service -Name $c.Name -ErrorAction SilentlyContinue
        if ($s -and $s.Status -eq 'Running') {
            Stop-Service -Name $c.Name -Force -ErrorAction SilentlyContinue
            Write-Log "Stopped $($c.Name)" 'OK'
        }
        # Registry Start = 4 (Disabled)
        $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$($c.Name)"
        Set-ItemProperty -Path $key -Name Start -Value 4
        # Belt-and-suspenders via SCM as well
        Set-Service -Name $c.Name -StartupType Disabled -ErrorAction SilentlyContinue
        Write-Log "Disabled $($c.Name) (registry Start=4)" 'FLAG'
    }
    catch {
        Write-Log "Failed on $($c.Name): $($_.Exception.Message)" 'WARN'
    }
}

Write-Host ''
Write-Log "Done. Undo anytime with: .\Audit-Services.ps1 -Restore `"$restoreFile`"" 'OK'
