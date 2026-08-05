$log = @()
function Add-Log($msg) { $script:log += $msg }

Add-Log "=== Scan top-level System32 / SysWOW64 for unsigned or non-Microsoft binaries (report only) ==="

$dirs = @(
    "C:\Windows\System32",
    "C:\Windows\SysWOW64"
)

foreach ($d in $dirs) {
    Add-Log "--- $d ---"
    Get-ChildItem -LiteralPath $d -File -Include *.exe,*.dll -Force -ErrorAction SilentlyContinue | ForEach-Object {
        $f = $_
        $sig = $null
        try { $sig = (Get-AuthenticodeSignature -LiteralPath $f.FullName -ErrorAction Stop).Status } catch { $sig = "CheckFailed" }
        $company = $null
        try { $company = $f.VersionInfo.CompanyName } catch {}

        $suspicious = $false
        $reasons = @()
        if ($sig -ne 'Valid') { $suspicious = $true; $reasons += "sig=$sig" }
        if ([string]::IsNullOrWhiteSpace($company) -or $company -notmatch 'Microsoft') {
            $suspicious = $true
            $reasons += "company='$company'"
        }

        if ($suspicious) {
            Add-Log ("FLAGGED: {0} | {1} bytes | Created={2} | {3}" -f $f.FullName, $f.Length, $f.CreationTime, ($reasons -join '; '))
        }
    }
}

Add-Log "=== Done. Review before quarantining -- some catalog-signed legit files may show sig != Valid. ==="

$log | Out-File -FilePath C:\Windows\Temp\scan_system32_syswow64_results.txt -Width 300
Write-Host "Done."
