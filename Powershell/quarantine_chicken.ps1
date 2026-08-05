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

Add-Log "=== Quarantine Chicken.exe ==="
Quarantine-File "C:\Windows\Chicken.exe"

Add-Log "=== While we're at it: sweep C:\Windows top-level only for other animal-themed strays ==="
Get-ChildItem -LiteralPath "C:\Windows" -File -Include *.exe -Force -ErrorAction SilentlyContinue | ForEach-Object {
    Add-Log "top-level C:\Windows exe: $($_.Name) ($($_.Length) bytes, Created=$($_.CreationTime))"
}

$log | Out-File -FilePath C:\Windows\Temp\quarantine_chicken_results.txt -Width 300
Write-Host "Done."
