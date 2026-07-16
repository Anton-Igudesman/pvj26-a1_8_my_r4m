<#
.SYNOPSIS
    Finds Windows services whose registry ImagePath is unquoted and contains a
    space, and (optionally) fixes them by wrapping the executable path in quotes.

.DESCRIPTION
    Remediates the "unquoted service path" issue. An ImagePath like
        C:\Program Files\My App\svc.exe -run
    is rewritten to
        "C:\Program Files\My App\svc.exe" -run
    leaving any command-line arguments untouched.

    AUDIT-ONLY by default: it lists what it would change and writes a CSV, but
    changes nothing. Pass -Apply to actually rewrite the registry. Before writing
    it saves a restore CSV of every original ImagePath, so you can undo with
    -Restore.

    The original registry value KIND is preserved (REG_SZ vs REG_EXPAND_SZ), so
    paths that use %SystemRoot% / %ProgramFiles% keep expanding correctly.

.PARAMETER Apply
    Actually write the quoted paths. Without this the script only reports.

.PARAMETER Restore
    Path to a restore CSV produced by a previous -Apply run. Re-writes the
    original ImagePath values and exits.

.PARAMETER OutputDir
    Where the report / restore CSV is written. Default: script directory.

.EXAMPLE
    .\Fix-UnquotedServicePaths.ps1
    Audit only. Shows vulnerable services and writes a CSV.

.EXAMPLE
    .\Fix-UnquotedServicePaths.ps1 -Apply
    Fix them (writes a restore file first, asks for confirmation).

.EXAMPLE
    .\Fix-UnquotedServicePaths.ps1 -Restore .\imagepath-restore-20260715-101500.csv
    Undo a previous fix.

.NOTES
    Run in an elevated (Administrator) PowerShell session.
#>

[CmdletBinding()]
param(
    [switch]$Apply,
    [string]$Restore,
    [string]$OutputDir = $PSScriptRoot
)

$ErrorActionPreference = 'Stop'
if (-not $OutputDir) { $OutputDir = (Get-Location).Path }
if (-not (Test-Path $OutputDir)) { New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Write-Log {
    param([string]$Message,[string]$Level='INFO')
    $c = switch ($Level) { 'WARN'{'Yellow'} 'FIX'{'Cyan'} 'OK'{'Green'} 'FLAG'{'Red'} default{'Gray'} }
    Write-Host ("[{0}] {1}" -f $Level,$Message) -ForegroundColor $c
}

$ServicesRoot = 'SYSTEM\CurrentControlSet\Services'

# ---------------------------------------------------------------------------
# Restore mode
# ---------------------------------------------------------------------------
if ($Restore) {
    if (-not (Test-Admin)) { Write-Log 'Restore requires Administrator.' 'WARN'; exit 1 }
    if (-not (Test-Path $Restore)) { Write-Log "Restore file not found: $Restore" 'WARN'; exit 1 }
    foreach ($r in Import-Csv $Restore) {
        try {
            $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("$ServicesRoot\$($r.Name)", $true)
            if ($null -eq $k) { Write-Log "Missing key: $($r.Name)" 'WARN'; continue }
            $kind = [Microsoft.Win32.RegistryValueKind]$r.Kind
            $k.SetValue('ImagePath', $r.OriginalImagePath, $kind)
            $k.Close()
            Write-Log "Restored $($r.Name)" 'OK'
        } catch { Write-Log "Failed restoring $($r.Name): $($_.Exception.Message)" 'WARN' }
    }
    Write-Log 'Restore complete.' 'OK'
    exit 0
}

# ---------------------------------------------------------------------------
# Scan
# ---------------------------------------------------------------------------
if (-not (Test-Admin)) {
    Write-Log 'Not elevated. Scan works, but -Apply needs Administrator.' 'WARN'
}

$root = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($ServicesRoot)
$names = $root.GetSubKeyNames()
Write-Log "Scanning $($names.Count) service keys..." 'INFO'

$findings = foreach ($name in $names) {
    $k = $null
    try { $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("$ServicesRoot\$name") } catch { continue }
    if ($null -eq $k) { continue }

    $raw = $k.GetValue('ImagePath', $null,
        [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    if ([string]::IsNullOrWhiteSpace($raw)) { $k.Close(); continue }

    $val = $raw.Trim()

    # Already quoted -> fine
    if ($val.StartsWith('"')) { $k.Close(); continue }

    # Isolate the executable portion: everything up to and including the first .exe
    $m = [regex]::Match($val, '^(?<exe>.*?\.exe)(?<rest>\s.*)?$',
        [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    if (-not $m.Success) { $k.Close(); continue }   # no .exe (e.g. driver) -> skip

    $exe  = $m.Groups['exe'].Value
    $rest = $m.Groups['rest'].Value

    # Only vulnerable if the executable path itself contains a space
    if ($exe -notmatch '\s') { $k.Close(); continue }

    $kind    = $k.GetValueKind('ImagePath')
    $newVal  = '"' + $exe + '"' + $rest
    $k.Close()

    [pscustomobject]@{
        Name             = $name
        OriginalImagePath= $raw
        ProposedImagePath= $newVal
        Kind             = $kind
    }
}

$report = Join-Path $OutputDir "unquoted-service-paths-$stamp.csv"
$findings | Export-Csv -Path $report -NoTypeInformation -Encoding UTF8

Write-Host ''
if (-not $findings) {
    Write-Log 'No unquoted service paths with spaces found. Nothing to fix.' 'OK'
    Write-Log "Report: $report" 'INFO'
    exit 0
}

Write-Log "Found $($findings.Count) vulnerable service path(s):" 'FLAG'
$findings | Format-Table Name, OriginalImagePath -AutoSize -Wrap | Out-String | Write-Host
Write-Log "Report written to: $report" 'OK'

# ---------------------------------------------------------------------------
# Apply
# ---------------------------------------------------------------------------
if (-not $Apply) {
    Write-Host ''
    Write-Log 'Audit-only run. Re-run with -Apply to add the quotes.' 'INFO'
    exit 0
}

if (-not (Test-Admin)) { Write-Log 'Administrator required to apply fixes.' 'WARN'; exit 1 }

Write-Host ''
Write-Log "About to rewrite $($findings.Count) ImagePath value(s)." 'FIX'
if ((Read-Host 'Type YES to proceed') -ne 'YES') { Write-Log 'Aborted.' 'WARN'; exit 0 }

# Backup first
$restoreFile = Join-Path $OutputDir "imagepath-restore-$stamp.csv"
$findings | Select-Object Name, OriginalImagePath, Kind |
    Export-Csv -Path $restoreFile -NoTypeInformation -Encoding UTF8
Write-Log "Restore file written: $restoreFile" 'OK'

foreach ($f in $findings) {
    try {
        $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("$ServicesRoot\$($f.Name)", $true)
        if ($null -eq $k) { Write-Log "Cannot open $($f.Name) for write." 'WARN'; continue }
        $k.SetValue('ImagePath', $f.ProposedImagePath, $f.Kind)
        $k.Close()
        Write-Log "Fixed $($f.Name) -> $($f.ProposedImagePath)" 'OK'
    } catch {
        Write-Log "Failed on $($f.Name): $($_.Exception.Message)" 'WARN'
    }
}

Write-Host ''
Write-Log "Done. Undo anytime with: .\Fix-UnquotedServicePaths.ps1 -Restore `"$restoreFile`"" 'OK'
