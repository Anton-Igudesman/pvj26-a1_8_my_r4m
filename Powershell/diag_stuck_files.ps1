$log = @()
function Add-Log($msg) { $script:log += $msg }

$stuckDirs = @(
    "C:\Windows\Boot\PCAT",
    "C:\Windows\diagnostics\system\WindowsMediaPlayerMediaLibrary",
    "C:\Windows\System32\Speech\SpeechUX"
)
$stuckFiles = @()
foreach ($d in $stuckDirs) {
    if (Test-Path $d) {
        Get-ChildItem -LiteralPath $d -Force -File -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -cmatch '[^\x00-\x7F]' } |
            ForEach-Object { $stuckFiles += $_.FullName }
    }
}
Add-Log "=== Resolved stuck file paths ==="
$stuckFiles | ForEach-Object { Add-Log $_ }

Add-Log "=== icacls (full ACL/owner detail) for each ==="
foreach ($f in $stuckFiles) {
    Add-Log "--- $f ---"
    Add-Log (icacls $f 2>&1 | Out-String)
}

Add-Log "=== Loaded minifilter drivers (fltmc filters) ==="
Add-Log (fltmc filters 2>&1 | Out-String)
Add-Log "=== Filter instances attached to volumes ==="
Add-Log (fltmc instances 2>&1 | Out-String)

Add-Log "=== Sysmon: search Operational log for events referencing these files (last 500 events, may miss older) ==="
try {
    $events = Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 2000 -ErrorAction Stop
    foreach ($f in $stuckFiles) {
        $leaf = Split-Path $f -Leaf
        $hits = $events | Where-Object { $_.Message -match [regex]::Escape($leaf) }
        Add-Log "--- Sysmon hits for $leaf : $($hits.Count) ---"
        $hits | Select-Object -First 5 | ForEach-Object {
            Add-Log ("[{0}] EventID={1}`n{2}" -f $_.TimeCreated, $_.Id, $_.Message)
        }
    }
} catch {
    Add-Log "Sysmon log query failed: $($_.Exception.Message)"
}

Add-Log "=== Current PendingFileRenameOperations ==="
$pfro = Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager" -Name PendingFileRenameOperations -ErrorAction SilentlyContinue
Add-Log ($pfro.PendingFileRenameOperations -join " | ")

Add-Log "=== Queue delete-on-reboot for the 3 stuck files via PendingFileRenameOperations ==="
try {
    $existing = @()
    if ($pfro -and $pfro.PendingFileRenameOperations) { $existing = $pfro.PendingFileRenameOperations }
    $new = $existing
    foreach ($f in $stuckFiles) {
        $ntPath = "\??\" + $f
        $new += $ntPath
        $new += ""   # empty destination = delete
        Add-Log "Queued for delete-on-reboot: $f"
    }
    Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager" -Name PendingFileRenameOperations -Value $new -Type MultiString
    Add-Log "PendingFileRenameOperations updated OK. These will be deleted on next reboot."
} catch {
    Add-Log "Failed to set PendingFileRenameOperations: $($_.Exception.Message)"
}

$log | Out-File -FilePath C:\Windows\Temp\diag_stuck_files_results.txt -Width 300
Write-Host "Done."
