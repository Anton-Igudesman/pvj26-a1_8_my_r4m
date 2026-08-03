<#
    Packs GroupGuard into one self-extracting file per role.

    Run this on the build machine. Carry the result to the target, run it, done.
    Sixteen files to copy onto every defended host during an event is sixteen
    chances to copy fifteen.

    The bundle embeds each payload base64-encoded with its SHA256, verifies
    every hash before writing anything, and refuses as a whole if one fails: a
    partially written agent is worse than none, because it looks installed.

        .\Build-GGBundle.ps1                      all three roles
        .\Build-GGBundle.ps1 -Role Agent -OutputPath .\dist
#>

[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [ValidateSet('Agent', 'Collector', 'Console', 'All')]
    [string]$Role = 'All',

    [string]$OutputPath = '',

    [string]$SourcePath = ''
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

if (-not $SourcePath) { $SourcePath = $PSScriptRoot }
if (-not $OutputPath) { $OutputPath = Join-Path $PSScriptRoot 'dist' }

function Write-GGOut {
    [CmdletBinding()]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '',
        Justification = 'CLI output for an operator. The pipeline is reserved for the exit code.')]
    param(
        [Parameter(Mandatory = $true, ValueFromPipeline = $true)][AllowEmptyString()][string]$Text
    )

    process { Write-Host $Text }
}

# What each role actually needs on disk. The console and the GUI never go onto a
# defended host, and the agent never carries the collector's WEF material.
$script:RoleContent = @{
    'Agent' = @(
        'GroupGuard.Core.ps1',
        'GroupGuard.ps1',
        'groupguard.config.json',
        'baseline.example.json',
        'restricted.example.inf',
        'Configure-WefSource.ps1'
    )
    'Collector' = @(
        'GroupGuard.Core.ps1',
        'GroupGuard-Collector.ps1',
        'GroupGuard-Subscription.xml',
        'GroupGuard-Subscription-Secondary.xml',
        'groupguard.config.json'
    )
    'Console' = @(
        'GroupGuard.Core.ps1',
        'GroupGuard-Console.ps1',
        'GroupGuard-Gui.ps1',
        'groupguard.config.json',
        'alert-card.md',
        'README.md'
    )
}

function New-GGBundle {
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([string])]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Guarded below before anything is written.')]
    param(
        [Parameter(Mandatory = $true)][string]$RoleName,
        [Parameter(Mandatory = $true)][string]$From,
        [Parameter(Mandatory = $true)][string]$To
    )

    $payload = New-Object 'System.Collections.Generic.List[string]'
    $manifest = New-Object 'System.Collections.Generic.List[string]'

    foreach ($name in $script:RoleContent[$RoleName]) {
        $path = Join-Path $From $name
        if (-not (Test-Path -LiteralPath $path)) {
            throw ('missing source file: {0}' -f $path)
        }

        $bytes = [System.IO.File]::ReadAllBytes($path)
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try {
            $hash = (($sha.ComputeHash($bytes) | ForEach-Object { $_.ToString('x2') }) -join '')
        } finally {
            $sha.Dispose()
        }

        $encoded = [Convert]::ToBase64String($bytes)
        # Wrapped so the emitted file stays readable and diffable rather than
        # being one unreviewable line per script.
        $wrapped = New-Object 'System.Collections.Generic.List[string]'
        for ($offset = 0; $offset -lt $encoded.Length; $offset += 120) {
            $take = [math]::Min(120, $encoded.Length - $offset)
            $wrapped.Add("'" + $encoded.Substring($offset, $take) + "'")
        }

        # Braces are doubled because -f treats a single brace as a placeholder.
        $payload.Add(("    @{{ Name = '{0}'; Hash = '{1}'; Data = @(" -f $name, $hash))
        $payload.Add('        ' + ($wrapped -join ",`n        "))
        $payload.Add('    ) }')
        $manifest.Add(('{0}  {1}' -f $hash.Substring(0, 16), $name))
    }

    $body = $payload -join "`n"
    $manifestText = ($manifest | ForEach-Object { '    ' + $_ }) -join "`n"

    $template = @"
<#
    GroupGuard $RoleName bundle. Self-extracting, self-verifying.

    One file. Copy it to the target and run it. It writes the $RoleName content
    into the install root, verifies every SHA256 before writing anything, and
    then runs the install.

    It refuses as a whole if any hash fails. A partially written agent is worse
    than no agent, because it looks installed.

    Contents:
$manifestText

    A default machine blocks unsigned local scripts, so launch this bundle with
    the policy bypassed. Deployment over Invoke-Command -FilePath already does
    this; a manual run needs it spelled out:

        powershell -ExecutionPolicy Bypass -File .\GroupGuard-$RoleName-Bundle.ps1 -Enforce
        powershell -ExecutionPolicy Bypass -File .\GroupGuard-$RoleName-Bundle.ps1 -Enforce -WithService
        powershell -ExecutionPolicy Bypass -File .\GroupGuard-$RoleName-Bundle.ps1 -ExtractOnly
#>

[CmdletBinding(SupportsShouldProcess = `$true)]
param(
    [string]`$InstallRoot = 'C:\ProgramData\gg',
    [switch]`$Enforce,
    [switch]`$ExtractOnly,
    # Section 6.6's second execution path. Without it a bundle-deployed host
    # runs on scheduled tasks alone, and stopping the Schedule service takes all
    # four of them out in one action -- which is the single event the service
    # exists to survive. It is opt-in rather than default because it creates a
    # service account and an operator should be choosing to do that.
    [switch]`$WithService,
    # Dedicated local account instead of the virtual service account. Neither is
    # LocalSystem; see the identity discussion in the agent.
    [switch]`$ServicePassword,
    [string]`$RunAsAccount = 'S-1-5-18',
    [string[]]`$ProtectedSids = @()
)

`$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

function Write-GGOut {
    [CmdletBinding()]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '',
        Justification = 'CLI output for an operator. The pipeline is reserved for the exit code.')]
    param(
        [Parameter(Mandatory = `$true, ValueFromPipeline = `$true)][AllowEmptyString()][string]`$Text
    )

    process { Write-Host `$Text }
}

`$script:Content = @(
$body
)

try {
    # Verify everything before writing anything. Half an agent is not an agent.
    `$verified = New-Object 'System.Collections.Generic.List[psobject]'
    foreach (`$entry in `$script:Content) {
        `$bytes = [Convert]::FromBase64String((`$entry.Data -join ''))
        `$sha = [System.Security.Cryptography.SHA256]::Create()
        try {
            `$actual = ((`$sha.ComputeHash(`$bytes) | ForEach-Object { `$_.ToString('x2') }) -join '')
        } finally {
            `$sha.Dispose()
        }
        if (`$actual -ne `$entry.Hash) {
            throw ('bundle integrity failure on {0}: expected {1}, got {2}' -f `$entry.Name, `$entry.Hash, `$actual)
        }
        `$verified.Add([pscustomobject]@{ Name = `$entry.Name; Bytes = `$bytes })
    }
    Write-GGOut ('{0} payload(s) verified' -f `$verified.Count)

    if (-not (Test-Path -LiteralPath `$InstallRoot)) {
        New-Item -ItemType Directory -Path `$InstallRoot -Force | Out-Null
    }

    if (`$PSCmdlet.ShouldProcess(`$InstallRoot, 'write GroupGuard $RoleName content')) {
        foreach (`$entry in `$verified) {
            [System.IO.File]::WriteAllBytes((Join-Path `$InstallRoot `$entry.Name), `$entry.Bytes)
            Write-GGOut ('  wrote {0}' -f `$entry.Name)
        }
    }

    # The bundle's own hash is what tells you two hosts are running the same
    # build. It is the same question section 12.6 answers as DRIFT.
    `$self = (Get-FileHash -LiteralPath `$PSCommandPath -Algorithm SHA256).Hash
    Write-GGOut ''
    Write-GGOut ('bundle sha256 {0}' -f `$self)

    if (`$ExtractOnly) {
        Write-GGOut 'extracted, not installed'
        exit 0
    }

    `$entryScript = '$(if ($RoleName -eq 'Agent') { 'GroupGuard.ps1' } elseif ($RoleName -eq 'Collector') { 'GroupGuard-Collector.ps1' } else { '' })'
    if (-not `$entryScript) {
        Write-GGOut 'console content has no install step; run GroupGuard-Console.ps1 from the install root'
        exit 0
    }

    `$argument = @('-Install', '-InstallRoot', `$InstallRoot,
                  '-ConfigPath', (Join-Path `$InstallRoot 'groupguard.config.json'))
    if (`$Enforce) {
        `$argument += '-Enforce'
    } else {
        # -DryRun is the default everywhere else in this system and it is the
        # default here too.
        `$argument += '-DryRun'
    }
    if (`$WithService) { `$argument += '-WithService' }
    if (`$ServicePassword) { `$argument += '-ServicePassword' }
    if (`$RunAsAccount -ne 'S-1-5-18') { `$argument += @('-RunAsAccount', `$RunAsAccount) }
    if (`$ProtectedSids.Count -gt 0) { `$argument += @('-ProtectedSids', (`$ProtectedSids -join ',')) }

    # The extracted entry script is unsigned, so it is launched through a child
    # powershell with -ExecutionPolicy Bypass. A default machine blocks unsigned
    # local scripts, which is exactly what stops the install otherwise.
    `$entryPath = Join-Path `$InstallRoot `$entryScript
    Write-GGOut ''
    Write-GGOut ('running {0} {1}' -f `$entryScript, (`$argument -join ' '))
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File `$entryPath @argument
    exit `$LASTEXITCODE
} catch {
    Write-Error ('bundle failed: {0}' -f `$_.Exception.Message)
    exit 1
}
"@

    if (-not $PSCmdlet.ShouldProcess($To, 'write bundle')) { return '' }
    Set-Content -LiteralPath $To -Value $template -Encoding UTF8
    return (Get-FileHash -LiteralPath $To -Algorithm SHA256).Hash
}

$exitCode = 0

try {
    if (-not (Test-Path -LiteralPath $OutputPath)) {
        New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
    }

    $roles = @($Role)
    if ($Role -eq 'All') { $roles = @('Agent', 'Collector', 'Console') }

    Write-GGOut 'GroupGuard bundler'
    Write-GGOut ''

    foreach ($name in $roles) {
        $target = Join-Path $OutputPath ('GroupGuard-{0}-Bundle.ps1' -f $name)
        $hash = New-GGBundle -RoleName $name -From $SourcePath -To $target
        if (-not $hash) { continue }

        $size = [math]::Round((Get-Item -LiteralPath $target).Length / 1KB)
        Write-GGOut ('{0,-10} {1,5} KB  {2}  {3}' -f $name, $size, $hash.Substring(0, 16), (Split-Path -Leaf $target))
        Write-GGOut ('           {0} file(s): {1}' -f $script:RoleContent[$name].Count, ($script:RoleContent[$name] -join ' '))
    }

    Write-GGOut ''
    Write-GGOut ('output: {0}' -f $OutputPath)
    Write-GGOut 'compare the bundle hash across hosts; two that differ are not running the same build'
} catch {
    Write-Error ('bundler failed: {0}' -f $_.Exception.Message)
    $exitCode = 1
}

exit $exitCode
