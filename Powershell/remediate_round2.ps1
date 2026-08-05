$log = @()

$log += "=== Fix CatFacts service registry ACL and delete ==="
try {
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey(
        "SYSTEM\CurrentControlSet\Services\CatFacts",
        [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,
        [System.Security.AccessControl.RegistryRights]::TakeOwnership
    )
    $acl = $key.GetAccessControl()
    $acl.SetOwner([System.Security.Principal.NTAccount]"BUILTIN\Administrators")
    $key.SetAccessControl($acl)
    $key.Close()

    $key2 = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey(
        "SYSTEM\CurrentControlSet\Services\CatFacts",
        [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,
        [System.Security.AccessControl.RegistryRights]::ChangePermissions
    )
    $acl2 = $key2.GetAccessControl()
    $rule = New-Object System.Security.AccessControl.RegistryAccessRule("BUILTIN\Administrators","FullControl","Allow")
    $acl2.SetAccessRule($rule)
    $key2.SetAccessControl($acl2)
    $key2.Close()
    $log += "Service key ownership/ACL fixed OK"
} catch {
    $log += "Service key ACL fix FAILED: $($_.Exception.Message)"
}

$log += (sc.exe delete CatFacts 2>&1 | Out-String)

$log += "=== Quarantine zipfldr.exe and dcup5.exe ==="
$known = @("C:\Windows\Speech\Common\zipfldr.exe","C:\Windows\ImmersiveControlPanel\dcup5.exe")
foreach ($p in $known) {
    if (Test-Path $p) {
        takeown /f $p | Out-Null
        icacls $p /grant Administrators:F | Out-Null
        try { (Get-Item $p -Force).Attributes = 'Normal' } catch {}
        try {
            Rename-Item -Path $p -NewName ((Split-Path $p -Leaf) + ".quarantine") -Force -ErrorAction Stop
            $log += "$p QUARANTINE SUCCESS"
        } catch {
            $log += "$p QUARANTINE FAILED: $($_.Exception.Message)"
        }
    }
}

$log += "=== Directory listings to find the other 3 payloads by sight, not guessed names ==="
$dirs = @(
    "C:\Program Files\Windows Media Player",
    "C:\Windows\SysWOW64\Com",
    "C:\Windows\System32\spool\tools"
)
foreach ($d in $dirs) {
    $log += "--- $d ---"
    if (Test-Path $d) {
        Get-ChildItem -Path $d -Force -File -ErrorAction SilentlyContinue | ForEach-Object {
            $log += "$($_.Length) bytes | $($_.Attributes) | Created=$($_.CreationTime)"
            $log += ("  --> " + $_.FullName)
        }
    } else {
        $log += "PATH DOES NOT EXIST"
    }
}

$log += "=== Broader safety net: any 4.5-6.5MB exe anywhere under C:\Windows or C:\Program Files, created in the last 30 days ==="
$cutoff = (Get-Date).AddDays(-30)
Get-ChildItem -Path "C:\Windows","C:\Program Files","C:\Program Files (x86)" -Recurse -Include *.exe -Force -ErrorAction SilentlyContinue |
    Where-Object { $_.Length -gt 4500000 -and $_.Length -lt 6500000 -and $_.CreationTime -gt $cutoff } |
    ForEach-Object {
        $log += "$($_.Length) bytes | Created=$($_.CreationTime) | $($_.FullName)"
    }

$log | Out-File -FilePath C:\Windows\Temp\remediate_round2_results.txt -Width 300
Write-Host "Done."
