$log = @()
function Add-Log($msg) { $script:log += $msg }

function Quarantine-File($p) {
    if (-not (Test-Path -LiteralPath $p)) { Add-Log "$p : not present, skipping"; return }
    Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.ExecutablePath -eq $p } | ForEach-Object {
        Add-Log "Killing PID $($_.ProcessId) holding $p"
        Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
    }
    takeown /f $p 2>&1 | Out-Null
    icacls $p /grant Administrators:F 2>&1 | Out-Null
    try { (Get-Item -LiteralPath $p -Force).Attributes = 'Normal' } catch {}
    try {
        $leaf = Split-Path $p -Leaf
        Rename-Item -LiteralPath $p -NewName ($leaf + ".quarantine") -Force -ErrorAction Stop
        Add-Log "$p QUARANTINE SUCCESS"
    } catch {
        Add-Log "$p QUARANTINE FAILED: $($_.Exception.Message)"
    }
}

Add-Log "=== ROUND 5: retry the 3 files round 4 couldn't quarantine (locked) ==="
$stuck = @(
    "C:\Windows\Boot\PCAT\memtest.exe",
    "C:\Windows\diagnostics\system\WindowsMediaPlayerMediaLibrary\RS_MediaLibCorruptel.dll",
    "C:\Windows\System32\Speech\SpeechUX\SpeechUXWiz.exe"
)
# names above are ASCII placeholders; re-resolve actual homoglyph filenames live so we don't
# have to hand-type the exact unicode characters (fragile / lossy through terminal encoding)
$stuckDirs = @(
    "C:\Windows\Boot\PCAT",
    "C:\Windows\diagnostics\system\WindowsMediaPlayerMediaLibrary",
    "C:\Windows\System32\Speech\SpeechUX"
)
foreach ($d in $stuckDirs) {
    if (-not (Test-Path $d)) { continue }
    Get-ChildItem -LiteralPath $d -Force -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -cmatch '[^\x00-\x7F]' } |
        ForEach-Object {
            Add-Log "Retrying: $($_.FullName)"
            Quarantine-File $_.FullName
        }
}

Add-Log "=== Neutralize the 5 other infected PowerShell profiles found in round 4 ==="
$profiles = @(
    "C:\Users\All Users\Documents\WindowsPowerShell\Microsoft.PowerShell_profile.ps1",
    "C:\Users\Default\Documents\WindowsPowerShell\Microsoft.PowerShell_profile.ps1",
    "C:\Users\Default User\Documents\WindowsPowerShell\Microsoft.PowerShell_profile.ps1",
    "C:\Users\Public\Documents\WindowsPowerShell\Microsoft.PowerShell_profile.ps1",
    "C:\Users\User\Documents\WindowsPowerShell\Microsoft.PowerShell_profile.ps1"
)
foreach ($p in $profiles) {
    Quarantine-File $p
}

Add-Log "=== Re-verify CatFacts service state ==="
Add-Log (Get-Service -Name CatFacts -ErrorAction SilentlyContinue | Out-String)
Add-Log (sc.exe query CatFacts 2>&1 | Out-String)

Add-Log "=== Audit IFEO (Image File Execution Options) for accessibility-binary debugger hijacks (report only, not modifying -- GPO handling utilman.exe) ==="
$ifeoBase = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
$accessibilityBins = @("utilman.exe","sethc.exe","osk.exe","Magnify.exe","Narrator.exe","DisplaySwitch.exe","AtBroker.exe")
foreach ($bin in $accessibilityBins) {
    $key = Join-Path $ifeoBase $bin
    if (Test-Path $key) {
        $props = Get-ItemProperty -Path $key -ErrorAction SilentlyContinue
        $dbg = $props.Debugger
        if ($dbg) {
            Add-Log "IFEO HIJACK FOUND: $bin -> Debugger = $dbg"
        } else {
            Add-Log "$bin has an IFEO key but no Debugger value (flags: $($props.PSObject.Properties.Name -join ','))"
        }
    }
}

Add-Log "=== Final homoglyph sweep pass (confirm nothing new/regenerated) ==="
$remaining = Get-ChildItem -Path "C:\Windows","C:\Program Files","C:\Program Files (x86)" -Recurse -Include *.exe,*.dll -Force -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -cmatch '[^\x00-\x7F]' }
Add-Log "Remaining non-ASCII-named files: $($remaining.Count)"
$remaining | ForEach-Object { Add-Log "  STILL PRESENT: $($_.FullName)" }

$log | Out-File -FilePath C:\Windows\Temp\remediate_round5_results.txt -Width 300
Write-Host "Done."
