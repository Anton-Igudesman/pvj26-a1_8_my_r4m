$log = @()
function Add-Log($msg) { $script:log += $msg }

Add-Log "=== Before ==="
Add-Log (Get-Service -Name TermService | Select-Object Name,Status,StartType | Out-String)

Add-Log "=== Set StartType Automatic + Start ==="
try {
    Set-Service -Name TermService -StartupType Automatic -ErrorAction Stop
    Add-Log "Set-Service StartupType Automatic: OK"
} catch {
    Add-Log "Set-Service FAILED: $($_.Exception.Message)"
}
try {
    Start-Service -Name TermService -ErrorAction Stop
    Add-Log "Start-Service: OK"
} catch {
    Add-Log "Start-Service FAILED: $($_.Exception.Message)"
}

Add-Log "=== After ==="
Add-Log (Get-Service -Name TermService | Select-Object Name,Status,StartType | Out-String)

$log | Out-File -FilePath C:\Windows\Temp\fix_termservice_results.txt -Width 300
Write-Host "Done."
