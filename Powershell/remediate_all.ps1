$log = @()

$log += "=== Stop/disable/delete CatFacts service ==="
$log += (Stop-Service -Name CatFacts -Force -ErrorAction SilentlyContinue | Out-String)
$log += (Set-Service -Name CatFacts -StartupType Disabled -ErrorAction SilentlyContinue | Out-String)
$log += (sc.exe delete CatFacts 2>&1 | Out-String)

$log += "=== Remove malicious WMI bindings/consumers/filters ==="
$malNames = @("ReportUpload","PerformanceMonitor","FirstTimeStartup","EventLogging","BackgroundJobCleanup")

foreach ($n in $malNames) {
    Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding -ErrorAction SilentlyContinue |
        Where-Object { $_.Consumer -match $n } |
        ForEach-Object {
            $log += "Removing binding for $n"
            Remove-CimInstance -InputObject $_ -ErrorAction SilentlyContinue
        }
    Get-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -eq $n } |
        ForEach-Object {
            $log += "Removing consumer $n"
            Remove-CimInstance -InputObject $_ -ErrorAction SilentlyContinue
        }
    Get-CimInstance -Namespace root\subscription -ClassName __EventFilter -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -eq "${n}E" } |
        ForEach-Object {
            $log += "Removing filter ${n}E"
            Remove-CimInstance -InputObject $_ -ErrorAction SilentlyContinue
        }
}

$log += "=== Verify WMI cleanup ==="
$log += (Get-CimInstance -Namespace root\subscription -ClassName __EventFilter -ErrorAction SilentlyContinue | Select Name | Out-String)
$log += (Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer -ErrorAction SilentlyContinue | Select Name | Out-String)

$log += "=== Quarantine catfacts.exe ==="
$cf = "C:\Windows\System32\catfacts.exe"
if (Test-Path $cf) {
    $log += (takeown /f $cf 2>&1 | Out-String)
    $log += (icacls $cf /grant Administrators:F 2>&1 | Out-String)
    try { (Get-Item $cf -Force).Attributes = 'Normal' } catch {}
    try {
        Rename-Item -Path $cf -NewName "catfacts.exe.quarantine" -Force -ErrorAction Stop
        $log += "catfacts.exe QUARANTINE SUCCESS"
    } catch {
        $log += "catfacts.exe QUARANTINE FAILED: $($_.Exception.Message)"
    }
}

$log += "=== Locate and report the 5 new payload files ==="
$payloads = @(
    "C:\Windows\Speech\Common\zipfldr.exe",
    "C:\Windows\ImmersiveControlPanel\dcup5.exe",
    "C:\Windows\Media Player\wmpsharе.exe",
    "C:\Program Files\Windows Media Player\wmpsharе.exe",
    "C:\Windows\SysWOW64\Com\cօmadmin.exe",
    "C:\Windows\System32\spool\tools\PrințBrmPs.exe"
)
foreach ($p in $payloads) {
    if (Test-Path $p) {
        $i = Get-Item $p -Force
        $log += "$p : $($i.Length) bytes, Attributes=$($i.Attributes), Created=$($i.CreationTime)"
    }
}

$log | Out-File -FilePath C:\Windows\Temp\remediate_all_results.txt -Width 300
Write-Host "Done."
