$log = @()
function Add-Log($msg) { $script:log += $msg }

Add-Log "=== ROUND 4: kill the hidden InputMethod payload launched by the malicious PS profile ==="
Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
    $_.ExecutablePath -and ($_.ExecutablePath -match 'InputMethod\\CHT\\' -or ($_.Name -cmatch '[^\x00-\x7F]'))
} | ForEach-Object {
    Add-Log "Killing PID $($_.ProcessId) : $($_.ExecutablePath)"
    Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
}

function Quarantine-File($p) {
    if (-not (Test-Path -LiteralPath $p)) { return }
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

Add-Log "=== Quarantine the malicious PowerShell profile ==="
Quarantine-File "C:\Users\Administrator\Documents\WindowsPowerShell\Microsoft.PowerShell_profile.ps1"

Add-Log "=== Quarantine known InputMethod\CHT homoglyph payloads ==="
Get-ChildItem -LiteralPath "C:\Windows\System32\InputMethod\CHT" -Force -File -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -cmatch '[^\x00-\x7F]' } |
    ForEach-Object { Quarantine-File $_.FullName }

Add-Log "=== Broaden homoglyph sweep: any non-ASCII filename anywhere under C:\Windows or C:\Program Files (catches timestomped copies the date filter missed) ==="
Get-ChildItem -Path "C:\Windows","C:\Program Files","C:\Program Files (x86)" -Recurse -Include *.exe,*.dll -Force -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -cmatch '[^\x00-\x7F]' } |
    ForEach-Object {
        Add-Log "Found homoglyph file: $($_.FullName) ($($_.Length) bytes, Created=$($_.CreationTime))"
        Quarantine-File $_.FullName
    }

Add-Log "=== Check for other infected PowerShell profiles (all users + all-hosts) ==="
$profilePaths = @(
    "C:\Windows\System32\WindowsPowerShell\v1.0\profile.ps1",
    "C:\Windows\System32\WindowsPowerShell\v1.0\Microsoft.PowerShell_profile.ps1",
    "C:\Windows\SysWOW64\WindowsPowerShell\v1.0\profile.ps1",
    "C:\Windows\SysWOW64\WindowsPowerShell\v1.0\Microsoft.PowerShell_profile.ps1"
)
Get-ChildItem "C:\Users" -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object {
    $profilePaths += Join-Path $_.FullName "Documents\WindowsPowerShell\profile.ps1"
    $profilePaths += Join-Path $_.FullName "Documents\WindowsPowerShell\Microsoft.PowerShell_profile.ps1"
}
foreach ($pp in $profilePaths) {
    if (Test-Path -LiteralPath $pp) {
        $content = Get-Content -LiteralPath $pp -Raw -ErrorAction SilentlyContinue
        Add-Log "PROFILE EXISTS: $pp"
        Add-Log "  content: $content"
    }
}

$log | Out-File -FilePath C:\Windows\Temp\remediate_round4_results.txt -Width 300
Write-Host "Done."
