$log = @()
function Add-Log($msg) { $script:log += $msg }

Add-Log "=== Remove IFEO Debugger hijacks: sethc.exe, Magnify.exe ==="
$ifeoBase = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
foreach ($bin in @("sethc.exe","Magnify.exe")) {
    $key = Join-Path $ifeoBase $bin
    if (Test-Path $key) {
        try {
            Remove-Item -Path $key -Recurse -Force -ErrorAction Stop
            Add-Log "$bin : IFEO key deleted"
        } catch {
            Add-Log "$bin : DELETE FAILED - $($_.Exception.Message)"
        }
    } else {
        Add-Log "$bin : no IFEO key present"
    }
}

Add-Log "=== Search entire C: for duck.exe ==="
Get-ChildItem -Path "C:\" -Recurse -Filter "*duck*.exe" -Force -ErrorAction SilentlyContinue |
    ForEach-Object {
        Add-Log "FOUND: $($_.FullName) ($($_.Length) bytes, Created=$($_.CreationTime), Attributes=$($_.Attributes))"
    }

$log | Out-File -FilePath C:\Windows\Temp\fix_ifeo_and_findduck_results.txt -Width 300
Write-Host "Done."
