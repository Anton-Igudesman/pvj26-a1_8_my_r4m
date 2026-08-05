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

Add-Log "=== Quarantine apache_bench.exe / mdmwhql0.exe / usermgr.exe ==="
Quarantine-File "C:\Windows\apache_bench.exe"
Quarantine-File "C:\Windows\mdmwhql0.exe"
Quarantine-File "C:\Windows\usermgr.exe"

Add-Log "=== Peek at iis.log (dated inside the campaign window) ==="
if (Test-Path "C:\Windows\iis.log") {
    Add-Log (Get-Content "C:\Windows\iis.log" -TotalCount 40 -ErrorAction SilentlyContinue | Out-String)
}

$log | Out-File -FilePath C:\Windows\Temp\quarantine_round7_results.txt -Width 300
Write-Host "Done."
