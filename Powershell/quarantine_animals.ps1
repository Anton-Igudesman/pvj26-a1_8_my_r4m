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

Add-Log "=== Quarantine blaster32.exe / dolphin.exe / maybe_im_malware.exe ==="
Quarantine-File "C:\Windows\System32\blaster32.exe"
Quarantine-File "C:\Windows\System32\dolphin.exe"
Quarantine-File "C:\Windows\System32\maybe_im_malware.exe"

$log | Out-File -FilePath C:\Windows\Temp\quarantine_animals_results.txt -Width 300
Write-Host "Done."
