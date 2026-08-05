$log = @()
function Add-Log($msg) { $script:log += $msg }

function Quarantine-File($p) {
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

Add-Log "=== Search C:\ for rickroll-pattern files ==="
$patterns = @("*rick*roll*", "*nevergonna*", "*never_gonna*", "*astley*", "*rr0ll*")
$found = @()
foreach ($pat in $patterns) {
    $found += Get-ChildItem -Path "C:\" -Recurse -Include $pat -Force -ErrorAction SilentlyContinue
}
$found = $found | Sort-Object FullName -Unique

foreach ($f in $found) {
    Add-Log "FOUND: $($f.FullName) ($($f.Length) bytes, Created=$($f.CreationTime))"
    Quarantine-File $f.FullName
}

Add-Log "=== Done. $($found.Count) file(s) found. ==="

$log | Out-File -FilePath C:\Windows\Temp\quarantine_rickroll_results.txt -Width 300
Write-Host "Done."
