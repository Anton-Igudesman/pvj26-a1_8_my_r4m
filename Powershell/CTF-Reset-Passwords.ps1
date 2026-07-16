<#
.SYNOPSIS
    CTF helper: reset every AD user's password to a random 20-character value
    and write the new credentials to a file.

.DESCRIPTION
    Generates a cryptographically-random 20-character password (upper, lower,
    digit, symbol - guaranteed at least one of each so it satisfies default
    complexity) for each in-scope user, resets the account password, and writes
    the results to a CSV plus a plain-text list.

    Safety:
      * Built-in Administrator, krbtgt, Guest, and the account running the script
        are excluded by default and cannot be reset (protects you from a lockout).
        Use -IncludeAdministrator to override for the built-in admin only.
      * -Exclude lets you protect additional accounts by SamAccountName.
      * -SearchBase limits scope to one OU.
      * Supports -WhatIf: previews which accounts would change without resetting.
      * The output file contains PLAINTEXT passwords - secure or destroy it after
        the event.

.PARAMETER Length
    Password length (default 20).

.PARAMETER SearchBase
    Optional OU DN to limit scope. Default: whole domain.

.PARAMETER Exclude
    Additional SamAccountNames to leave unchanged.

.PARAMETER IncludeAdministrator
    Also reset the built-in Administrator (still never touches krbtgt/the running user).

.EXAMPLE
    .\21-CTF-Reset-Passwords.ps1 -WhatIf
    .\21-CTF-Reset-Passwords.ps1 -SearchBase "OU=Departments,OU=Lab,DC=lab,DC=local"
    .\21-CTF-Reset-Passwords.ps1 -Exclude gamemaster,scoreboard
#>

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [ValidateRange(8,127)] [int] $Length = 20,
    [string]   $SearchBase,
    [string[]] $Exclude = @(),
    [switch]   $IncludeAdministrator,
    [string]   $OutputFolder = "$env:USERPROFILE\Desktop\CTF"
)

$ErrorActionPreference = "Stop"
Import-Module ActiveDirectory

$null  = New-Item -ItemType Directory -Path $OutputFolder -Force
$stamp = Get-Date -Format "yyyyMMdd-HHmmss"

# --- Cryptographically secure random password ----------------------------
function New-RandomPassword {
    param([int] $Len = 20)

    $lower = 'abcdefghijkmnopqrstuvwxyz'          # no l
    $upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ'           # no I, O
    $digit = '23456789'                           # no 0,1
    $sym   = '!@#$%^&*()-_=+[]{}?'
    $all   = $lower + $upper + $digit + $sym

    # RandomNumberGenerator = crypto-strong (not Get-Random).
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $pick = {
            param($set)
            $bytes = New-Object 'byte[]' 4
            $rng.GetBytes($bytes)
            $val = [BitConverter]::ToUInt32($bytes, 0)
            $set[[int]($val % [uint32]$set.Length)]
        }
        # Guarantee one of each class, then fill the rest.
        $chars = @( (& $pick $lower), (& $pick $upper), (& $pick $digit), (& $pick $sym) )
        for ($i = $chars.Count; $i -lt $Len; $i++) { $chars += (& $pick $all) }

        # Fisher-Yates shuffle so the guaranteed chars aren't always first.
        for ($i = $chars.Count - 1; $i -gt 0; $i--) {
            $bytes = New-Object 'byte[]' 4
            $rng.GetBytes($bytes)
            $j = [int]([BitConverter]::ToUInt32($bytes,0) % [uint32]($i + 1))
            $tmp = $chars[$i]; $chars[$i] = $chars[$j]; $chars[$j] = $tmp
        }
        -join $chars
    }
    finally { $rng.Dispose() }
}

# --- Scope ----------------------------------------------------------------
$neverTouch = @('krbtgt','Guest', $env:USERNAME)
if (-not $IncludeAdministrator) { $neverTouch += 'Administrator' }
$neverTouch = $neverTouch + $Exclude | Sort-Object -Unique

$getParams = @{ Filter = '*'; Properties = 'Enabled','DistinguishedName' }
if ($SearchBase) { $getParams['SearchBase'] = $SearchBase }
$targets = Get-ADUser @getParams |
    Where-Object { $neverTouch -notcontains $_.SamAccountName } |
    Sort-Object SamAccountName

if (-not $targets) { Write-Host "No in-scope accounts. Nothing to do." -ForegroundColor Green; return }

Write-Host "In scope: $($targets.Count) account(s)." -ForegroundColor Cyan
Write-Host "Excluded: $($neverTouch -join ', ')" -ForegroundColor Yellow

# --- Reset loop -----------------------------------------------------------
$results = New-Object System.Collections.Generic.List[object]
foreach ($u in $targets) {
    $pwd = New-RandomPassword -Len $Length
    if ($PSCmdlet.ShouldProcess($u.SamAccountName, "Reset password to a random $Length-char value")) {
        $secure = ConvertTo-SecureString $pwd -AsPlainText -Force
        Set-ADAccountPassword -Identity $u.SamAccountName -NewPassword $secure -Reset
        Write-Host "  reset: $($u.SamAccountName)" -ForegroundColor Green
    }
    $results.Add([pscustomobject]@{
        SamAccountName = $u.SamAccountName
        Name           = $u.Name
        NewPassword    = $pwd
        DistinguishedName = $u.DistinguishedName
    })
}

# --- Output files (only real when not -WhatIf) ---------------------------
if ($WhatIfPreference) {
    Write-Host "`n-WhatIf: no passwords changed and no credential file written." -ForegroundColor Magenta
    return
}

$csvPath = Join-Path $OutputFolder "CTF-NewPasswords-$stamp.csv"
$txtPath = Join-Path $OutputFolder "CTF-NewPasswords-$stamp.txt"

$results | Select-Object SamAccountName, Name, NewPassword |
    Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8

$lines = @("CTF password reset - generated $(Get-Date)", ("=" * 50))
$lines += $results | ForEach-Object { "{0,-24} {1}" -f $_.SamAccountName, $_.NewPassword }
$lines | Out-File -FilePath $txtPath -Encoding UTF8

Write-Host ""
Write-Host "Reset $($results.Count) passwords." -ForegroundColor Cyan
Write-Host "Credentials written to:" -ForegroundColor Green
Write-Host "  $txtPath"
Write-Host "  $csvPath"
Write-Host ""
Write-Host "WARNING: these files contain PLAINTEXT passwords. Secure or delete them after the event." -ForegroundColor Red
