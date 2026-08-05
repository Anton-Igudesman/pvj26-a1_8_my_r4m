$log = @()
function Add-Log($msg) { $script:log += $msg }

Add-Log "=== ROUND 3: reset CatFacts service security descriptor (registry ACL alone wasn't enough) ==="
try {
    $sddlOut = sc.exe sdset CatFacts "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;AU)(A;;CCLCSWLOCRRC;;;PU)" 2>&1
    Add-Log ($sddlOut | Out-String)
} catch { Add-Log "sdset failed: $($_.Exception.Message)" }

Add-Log "=== Kill any running process matching known-malicious image names ==="
$suspectNames = @("catfacts","zipfldr","dcup5")
Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
    $_.ExecutablePath -and ($suspectNames -contains ([IO.Path]::GetFileNameWithoutExtension($_.ExecutablePath)))
} | ForEach-Object {
    Add-Log "Killing PID $($_.ProcessId) : $($_.ExecutablePath)"
    Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
}

Add-Log "=== Stop/delete CatFacts service (retry after SDDL reset) ==="
Add-Log (Stop-Service -Name CatFacts -Force -ErrorAction SilentlyContinue | Out-String)
Add-Log (sc.exe delete CatFacts 2>&1 | Out-String)

Add-Log "=== Retry quarantine of zipfldr.exe (release lock first) ==="
$zf = "C:\Windows\Speech\Common\zipfldr.exe"
if (Test-Path $zf) {
    Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.ExecutablePath -eq $zf } | ForEach-Object {
        Add-Log "Killing PID $($_.ProcessId) holding zipfldr.exe"
        Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
    }
    takeown /f $zf 2>&1 | Out-Null
    icacls $zf /grant Administrators:F 2>&1 | Out-Null
    try { (Get-Item $zf -Force).Attributes = 'Normal' } catch {}
    try {
        Rename-Item -Path $zf -NewName "zipfldr.exe.quarantine" -Force -ErrorAction Stop
        Add-Log "zipfldr.exe QUARANTINE SUCCESS"
    } catch {
        Add-Log "zipfldr.exe QUARANTINE FAILED: $($_.Exception.Message)"
    }
}

Add-Log "=== Quarantine all payload binaries matching the drop-campaign signature (4.5-6.5MB, created within last 30 days) ==="
$cutoff = (Get-Date).AddDays(-30)
$targets = Get-ChildItem -Path "C:\Windows","C:\Program Files","C:\Program Files (x86)" -Recurse -Include *.exe -Force -ErrorAction SilentlyContinue |
    Where-Object { $_.Length -gt 4500000 -and $_.Length -lt 6500000 -and $_.CreationTime -gt $cutoff }

foreach ($t in $targets) {
    $p = $t.FullName
    Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.ExecutablePath -eq $p } | ForEach-Object {
        Add-Log "Killing PID $($_.ProcessId) holding $p"
        Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
    }
    takeown /f $p 2>&1 | Out-Null
    icacls $p /grant Administrators:F 2>&1 | Out-Null
    try { (Get-Item $p -Force).Attributes = 'Normal' } catch {}
    try {
        Rename-Item -Path $p -NewName ($t.Name + ".quarantine") -Force -ErrorAction Stop
        Add-Log "$p QUARANTINE SUCCESS"
    } catch {
        Add-Log "$p QUARANTINE FAILED: $($_.Exception.Message)"
    }
}

Add-Log "=== Quarantine homoglyph-named files (non-ASCII filenames) in known-targeted directories ==="
$dirs = @(
    "C:\Windows\SysWOW64\Com",
    "C:\Windows\System32\spool\tools",
    "C:\Program Files\Windows Media Player",
    "C:\Program Files\Windows Defender"
)
foreach ($d in $dirs) {
    if (-not (Test-Path $d)) { continue }
    Get-ChildItem -Path $d -Force -File -ErrorAction SilentlyContinue | Where-Object {
        $_.Name -cmatch '[^\x00-\x7F]'
    } | ForEach-Object {
        $p = $_.FullName
        Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.ExecutablePath -eq $p } | ForEach-Object {
            Add-Log "Killing PID $($_.ProcessId) holding $p"
            Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
        }
        takeown /f $p 2>&1 | Out-Null
        icacls $p /grant Administrators:F 2>&1 | Out-Null
        try { (Get-Item $p -Force).Attributes = 'Normal' } catch {}
        try {
            Rename-Item -Path $p -NewName ($_.Name + ".quarantine") -Force -ErrorAction Stop
            Add-Log "$p QUARANTINE SUCCESS (homoglyph match)"
        } catch {
            Add-Log "$p QUARANTINE FAILED: $($_.Exception.Message)"
        }
    }
}

Add-Log "=== Re-verify WMI persistence is gone ==="
Add-Log (Get-CimInstance -Namespace root\subscription -ClassName __EventFilter -ErrorAction SilentlyContinue | Select Name | Out-String)
Add-Log (Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer -ErrorAction SilentlyContinue | Select Name | Out-String)

Add-Log "=== Check Scheduled Tasks for suspicious actions ==="
Get-ScheduledTask -ErrorAction SilentlyContinue | ForEach-Object {
    $task = $_
    $task.Actions | ForEach-Object {
        $a = "$($_.Execute) $($_.Arguments)"
        if ($a -match "catfacts|zipfldr|dcup5|Speech\\Common|ImmersiveControlPanel|SystemApps\\Microsoft\.|MiracastView|SystemResetPlatform") {
            Add-Log "SUSPICIOUS TASK: $($task.TaskPath)$($task.TaskName) -> $a"
        }
    }
}

Add-Log "=== Check Run/RunOnce autostart keys for suspicious entries ==="
$runKeys = @(
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"
)
foreach ($rk in $runKeys) {
    if (Test-Path $rk) {
        $props = Get-ItemProperty -Path $rk
        $props.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object {
            Add-Log "$rk : $($_.Name) = $($_.Value)"
        }
    }
}

$log | Out-File -FilePath C:\Windows\Temp\remediate_round3_results.txt -Width 300
Write-Host "Done."
