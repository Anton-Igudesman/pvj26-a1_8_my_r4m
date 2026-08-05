$log = @()
function Add-Log($msg) { $script:log += $msg }

$appcmd = "C:\Windows\System32\inetsrv\appcmd.exe"

Add-Log "=== IIS Sites ==="
if (Test-Path $appcmd) {
    Add-Log (& $appcmd list sites 2>&1 | Out-String)
    Add-Log "=== IIS Application Pools ==="
    Add-Log (& $appcmd list apppools 2>&1 | Out-String)
    Add-Log "=== IIS Virtual Directories / Apps ==="
    Add-Log (& $appcmd list vdirs 2>&1 | Out-String)
    Add-Log (& $appcmd list apps 2>&1 | Out-String)
} else {
    Add-Log "appcmd.exe not found -- IIS may not be fully installed"
}

Add-Log "=== Contents of C:\inetpub (recursive, all files) ==="
if (Test-Path "C:\inetpub") {
    Get-ChildItem -Path "C:\inetpub" -Recurse -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
        Add-Log ("{0} | {1} bytes | Created={2} | Modified={3}" -f $_.FullName, $_.Length, $_.CreationTime, $_.LastWriteTime)
    }
} else {
    Add-Log "C:\inetpub not present"
}

Add-Log "=== Flag likely web shells: script files with suspicious content patterns ==="
$scriptExts = @("*.aspx","*.asp","*.ashx","*.asmx","*.php","*.jsp")
$suspiciousPatterns = 'Eval\(|Execute\(|cmd\.exe|WScript\.Shell|Process\.Start|System\.Diagnostics\.Process|Request\[|eval\(base64_decode|shell_exec|passthru\('
if (Test-Path "C:\inetpub") {
    Get-ChildItem -Path "C:\inetpub" -Recurse -Include $scriptExts -Force -ErrorAction SilentlyContinue | ForEach-Object {
        $content = Get-Content -LiteralPath $_.FullName -Raw -ErrorAction SilentlyContinue
        if ($content -and ($content -match $suspiciousPatterns)) {
            Add-Log "SUSPICIOUS SCRIPT: $($_.FullName)"
            Add-Log ("  snippet: " + ($content.Substring(0, [Math]::Min(300, $content.Length)) -replace "`r`n"," "))
        }
    }
}

$log | Out-File -FilePath C:\Windows\Temp\check_iis_webshells_results.txt -Width 300
Write-Host "Done."
