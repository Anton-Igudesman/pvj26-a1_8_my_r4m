$log = @()
function Add-Log($msg) { $script:log += $msg }

function Quarantine-File($p) {
    if (-not (Test-Path -LiteralPath $p)) { Add-Log "$p : not present, skipping"; return }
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

Add-Log "=== Quarantine the 5 web shells ==="
Quarantine-File "C:\inetpub\wwwroot\.iis.asp"
Quarantine-File "C:\inetpub\wwwroot\shell.asp"
Quarantine-File "C:\inetpub\wwwroot\iis.asp"
Quarantine-File "C:\inetpub\wwwroot\aspnet_client\.iis_help.asp"
Quarantine-File "C:\inetpub\wwwroot\aspnet_client\shell.asp"

Add-Log "=== Stop the Default Web Site and Default FTP Site (illegitimate role on a DC) ==="
$appcmd = "C:\Windows\System32\inetsrv\appcmd.exe"
if (Test-Path $appcmd) {
    Add-Log (& $appcmd stop site "Default Web Site" 2>&1 | Out-String)
    Add-Log (& $appcmd stop site "Default FTP Site" 2>&1 | Out-String)
}
Add-Log "=== Set World Wide Web Publishing Service (W3SVC) to not auto-start ==="
try {
    Set-Service -Name W3SVC -StartupType Manual -ErrorAction Stop
    Stop-Service -Name W3SVC -Force -ErrorAction SilentlyContinue
    Add-Log "W3SVC set to Manual and stopped"
} catch {
    Add-Log "W3SVC change failed: $($_.Exception.Message)"
}

$log | Out-File -FilePath C:\Windows\Temp\quarantine_webshells_results.txt -Width 300
Write-Host "Done."
