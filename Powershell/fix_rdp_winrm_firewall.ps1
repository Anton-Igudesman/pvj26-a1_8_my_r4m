$log = @()
function Add-Log($msg) { $script:log += $msg }

Add-Log "=== Current network connection profile(s) ==="
Add-Log (Get-NetConnectionProfile | Format-Table InterfaceAlias,NetworkCategory,IPv4Connectivity | Out-String)

Add-Log "=== Current firewall profile states ==="
Add-Log (Get-NetFirewallProfile | Format-Table Name,Enabled,DefaultInboundAction,DefaultOutboundAction | Out-String)

Add-Log "=== Enable built-in Remote Desktop firewall rule group ==="
Add-Log (netsh advfirewall firewall set rule group="remote desktop" new enable=yes 2>&1 | Out-String)

Add-Log "=== Enable built-in Windows Remote Management firewall rule group ==="
Add-Log (netsh advfirewall firewall set rule group="Windows Remote Management" new enable=yes 2>&1 | Out-String)

Add-Log "=== Also ensure the WinRM-HTTP-In rule (may be named differently) is enabled ==="
Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -match 'Remote Management|Remote Desktop' } | ForEach-Object {
    if ($_.Enabled -ne 'True') {
        Enable-NetFirewallRule -Name $_.Name -ErrorAction SilentlyContinue
        Add-Log "Enabled rule: $($_.DisplayName)"
    }
}

Add-Log "=== Post-change rule states ==="
Add-Log (Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -match 'Remote Management|Remote Desktop' } | Select-Object DisplayName,Enabled,Direction,Action | Format-Table | Out-String)

$log | Out-File -FilePath C:\Windows\Temp\fix_rdp_winrm_firewall_results.txt -Width 300
Write-Host "Done."
