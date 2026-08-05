$log = @()
function Add-Log($msg) { $script:log += $msg }

$p = "C:\Windows\System32\duck.exe"
Add-Log "=== Quarantine duck.exe ==="
if (Test-Path -LiteralPath $p) {
    Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.ExecutablePath -eq $p } | ForEach-Object {
        Add-Log "Killing PID $($_.ProcessId) holding $p"
        Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
    }
    takeown /f $p 2>&1 | Out-Null
    icacls $p /grant Administrators:F 2>&1 | Out-Null
    try { (Get-Item -LiteralPath $p -Force).Attributes = 'Normal' } catch {}
    try {
        Rename-Item -LiteralPath $p -NewName "duck.exe.quarantine" -Force -ErrorAction Stop
        Add-Log "$p QUARANTINE SUCCESS"
    } catch {
        Add-Log "$p QUARANTINE FAILED: $($_.Exception.Message)"
    }
} else {
    Add-Log "$p not present"
}

$log | Out-File -FilePath C:\Windows\Temp\quarantine_duck_results.txt -Width 300
Write-Host "Done."
