<#
    GroupGuard Variant B, WEF collector.

    Consumes ForwardedEvents, resolves the allowlist for the originating host,
    and remediates over WinRM.

    Section 8: under the operating conditions in this design Variant B is the
    visibility path, not the enforcement path. Remediation over WinRM fails
    closed the moment an adversary disables WinRM, blocks 5985 or edits the
    firewall on a source host, and the collector holds a credential valid
    against every source. Run this in -DryRun alongside Variant A in -Enforce,
    and enable enforcement here only for hosts where the local agent cannot be
    installed.

    -DryRun is the default here as well.
#>

[CmdletBinding(SupportsShouldProcess = $true, DefaultParameterSetName = 'Poll')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', 'CredentialPath',
    Justification = 'A filesystem path to a DPAPI-protected Export-Clixml file, never a secret. The CLI name is fixed by section 12.4.')]
param(
    [Parameter(ParameterSetName = 'Install')]
    [switch]$Install,

    [Parameter(ParameterSetName = 'Uninstall')]
    [switch]$Uninstall,

    [Parameter(ParameterSetName = 'Run', Mandatory = $true)]
    [ValidateSet('Trigger', 'Poll')]
    [string]$Mode,

    [Parameter(ParameterSetName = 'Verify')]
    [switch]$Verify,

    [Parameter(ParameterSetName = 'Report')]
    [switch]$Report,

    [Parameter(ParameterSetName = 'Report')]
    [int]$Hours = 24,

    [Parameter(ParameterSetName = 'CheckPrivilege')]
    [switch]$CheckPrivilege,

    [switch]$Enforce,

    [switch]$DryRun,

    # Never a credential value, only a path to a DPAPI-protected file. Section 8:
    # nothing that authenticates is written into this script or into any log.
    [string]$CredentialPath = '',

    [string]$HostList = '',

    [string]$AllowlistRoot = 'C:\ProgramData\gg\allowlist',

    [string]$ConfigPath = 'C:\ProgramData\gg\groupguard.config.json',

    [string]$InstallRoot = 'C:\ProgramData\gg',

    [string]$CorePath = '',

    # A delegated account is preferable to SYSTEM here: section 8 requires that
    # this identity be able to modify the monitored groups on target hosts and
    # nothing more, and SYSTEM on the collector cannot be scoped that way.
    [string]$RunAsAccount = 'S-1-5-18'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

$script:GGInstallRoot = $InstallRoot
$script:GGCollectorTask = 'GG-Collector'

if (-not $CorePath) { $CorePath = Join-Path $PSScriptRoot 'GroupGuard.Core.ps1' }
if (-not (Test-Path -LiteralPath $CorePath)) {
    throw ('shared core not found: {0}' -f $CorePath)
}
. $CorePath
$script:GGRoot = $InstallRoot

function Write-GGOut {
    [CmdletBinding()]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '',
        Justification = 'CLI output for an operator. The pipeline is reserved for the exit code.')]
    param(
        [Parameter(Mandatory = $true, ValueFromPipeline = $true)]
        [AllowEmptyString()]
        [string]$Text
    )

    process { Write-Host $Text }
}

# ---------------------------------------------------------------------------
# Credential
# ---------------------------------------------------------------------------

function Get-GGCollectorCredential {
    <#
        Domain deployments should use a gMSA or a delegated account holding only
        the rights needed to modify the monitored groups on target hosts, never
        Domain Admin. In a workgroup the fallback is an Export-Clixml
        PSCredential under DPAPI, which binds the file to the account and the
        machine that wrote it: copying it elsewhere yields nothing.

        Returning $null is a supported state. It means read-only operation, and
        that is the intended posture for this component.
    #>
    [CmdletBinding()]
    [OutputType([System.Management.Automation.PSCredential])]
    param(
        [Parameter()][string]$FilePath = ''
    )

    if (-not $FilePath) { return $null }
    if (-not (Test-Path -LiteralPath $FilePath)) {
        Write-Warning ('credential file not present: {0}' -f $FilePath)
        return $null
    }

    try {
        return (Import-Clixml -LiteralPath $FilePath)
    } catch {
        # A DPAPI blob written by another account or on another machine cannot
        # be decrypted here, which is the property that makes the file safe to
        # have on disk.
        Write-Warning ('credential not usable by this account on this machine: {0}' -f $_.Exception.Message)
        return $null
    }
}

# ---------------------------------------------------------------------------
# Per-host allowlist
# ---------------------------------------------------------------------------

function Resolve-GGHostAllowlist {
    <#
        Section 8: host-specific baselines resolve as allowlist.<hostname>.json
        with a _default.json fallback.

        A host name arriving from an event is data from a machine that may be
        under attack, so it is validated against a host-name shape before it is
        ever used to build a path. Nothing here concatenates unvalidated input
        into a file path.
    #>
    [CmdletBinding()]
    [OutputType([psobject])]
    param(
        [Parameter(Mandatory = $true)][string]$SourceHost,
        [Parameter(Mandatory = $true)][string]$GroupSid,
        [Parameter(Mandatory = $true)][string]$RootPath
    )

    $empty = [pscustomobject]@{
        GroupSid = $GroupSid
        Allowed  = (New-Object 'System.Collections.Generic.HashSet[string]')
        Resolved = $false
    }

    $leaf = $SourceHost.Split('.')[0]
    if ($leaf -notmatch '^[A-Za-z0-9_-]{1,63}$') {
        Write-Warning ('rejected host name from event data: {0}' -f $SourceHost)
        return $empty
    }

    foreach ($candidate in @(('allowlist.{0}.json' -f $leaf), '_default.json')) {
        $path = Join-Path $RootPath $candidate
        if (-not (Test-Path -LiteralPath $path)) { continue }
        $baseline = Import-GGBaseline -FilePath $path
        $resolved = Resolve-GGAllowlist -GroupSid $GroupSid -Baseline $baseline
        if ($resolved.Resolved) { return $resolved }
    }

    return $empty
}

# ---------------------------------------------------------------------------
# Forwarded event parsing
# ---------------------------------------------------------------------------

function Read-GGForwardedEvent {
    <#
        Forwarded events are rendered differently from locally generated ones,
        so the parser has to handle both shapes. Reading the EventData by Data
        Name from the XML is what makes that possible: the rendered text differs,
        the data does not.

        The originating host comes from the System Computer field, not from
        anything in EventData.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter()][int]$WithinSeconds = 300,
        [Parameter()][int]$MaxEvent = 500
    )

    $after = [datetime]::Now.AddSeconds(-1 * $WithinSeconds)
    try {
        $events = Get-WinEvent -FilterHashtable @{
            LogName   = 'ForwardedEvents'
            Id        = @(4728, 4732, 4756)
            StartTime = $after
        } -MaxEvents $MaxEvent -ErrorAction Stop
    } catch {
        return @()
    }

    $seen = New-Object 'System.Collections.Generic.HashSet[string]'
    $parsed = New-Object 'System.Collections.Generic.List[psobject]'

    foreach ($logEntry in $events) {
        try {
            $xml = [xml]$logEntry.ToXml()
        } catch {
            continue
        }

        $data = @{}
        if ($null -ne $xml.Event.EventData) {
            foreach ($node in $xml.Event.EventData.Data) {
                if ($node.Name) { $data[[string]$node.Name] = [string]$node.'#text' }
            }
        }

        if (-not $data.ContainsKey('MemberSid') -or -not $data.ContainsKey('TargetSid')) { continue }

        $sourceHost = [string]$xml.Event.System.Computer
        if (-not $sourceHost) { continue }

        $logonId = ''
        if ($data.ContainsKey('SubjectLogonId')) { $logonId = $data['SubjectLogonId'] }

        # Each added member produces its own event and a single administrative
        # action produces several correlated ones.
        $key = '{0}|{1}|{2}|{3}' -f $sourceHost, $data['TargetSid'], $data['MemberSid'], $logonId
        if (-not $seen.Add($key)) { continue }

        $subjectSid = ''
        if ($data.ContainsKey('SubjectUserSid')) { $subjectSid = $data['SubjectUserSid'] }
        $subjectName = ''
        if ($data.ContainsKey('SubjectUserName')) { $subjectName = $data['SubjectUserName'] }
        $targetName = ''
        if ($data.ContainsKey('TargetUserName')) { $targetName = $data['TargetUserName'] }

        $parsed.Add([pscustomobject]@{
            EventId        = [int]$logEntry.Id
            TimeCreated    = $logEntry.TimeCreated
            SourceHost     = $sourceHost
            GroupSid       = $data['TargetSid']
            GroupName      = $targetName
            MemberSid      = $data['MemberSid']
            SubjectSid     = $subjectSid
            SubjectName    = $subjectName
            SubjectLogonId = $logonId
        })
    }

    return $parsed.ToArray()
}

# ---------------------------------------------------------------------------
# Remote remediation
# ---------------------------------------------------------------------------

function Test-GGRemoteMembership {
    <#
        Variants A and B may run at the same time. Variant A performs the
        removal and Variant B observes that the member is already gone, so
        "member not present" is success and never a failure.
    #>
    [CmdletBinding()]
    [OutputType([psobject])]
    param(
        [Parameter(Mandatory = $true)][string]$SourceHost,
        [Parameter(Mandatory = $true)][string]$GroupSid,
        [Parameter(Mandatory = $true)][string]$MemberSid,
        [Parameter()][AllowNull()][System.Management.Automation.PSCredential]$Credential
    )

    $block = {
        param([string]$Group, [string]$Member)
        $result = @{ Present = $false; Resolved = $false }
        try {
            $sid = New-Object System.Security.Principal.SecurityIdentifier($Group)
            $name = $sid.Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
            $result.Resolved = $true
            $adsi = [ADSI]("WinNT://./{0},group" -f $name)
            foreach ($entry in $adsi.PSBase.Invoke('Members')) {
                $bytes = $entry.GetType().InvokeMember('objectSid', 'GetProperty', $null, $entry, $null)
                if ($null -eq $bytes) { continue }
                if ((New-Object System.Security.Principal.SecurityIdentifier($bytes, 0)).Value -eq $Member) {
                    $result.Present = $true
                }
            }
        } catch {
            $result.Resolved = $false
        }
        return $result
    }

    try {
        $parameter = @{
            ComputerName = $SourceHost
            ScriptBlock  = $block
            ArgumentList = @($GroupSid, $MemberSid)
            ErrorAction  = 'Stop'
        }
        if ($null -ne $Credential) { $parameter['Credential'] = $Credential }
        $outcome = Invoke-Command @parameter
        return [pscustomobject]@{ Ok = $true; Present = [bool]$outcome.Present; Detail = '' }
    } catch {
        return [pscustomobject]@{ Ok = $false; Present = $false; Detail = $_.Exception.Message }
    }
}

function Remove-GGRemoteMember {
    <#
        The script block is a literal and only typed values cross into it. No
        host name, group name or SID from an event is ever concatenated into a
        command string.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([psobject])]
    param(
        [Parameter(Mandatory = $true)][string]$SourceHost,
        [Parameter(Mandatory = $true)][string]$GroupSid,
        [Parameter(Mandatory = $true)][string]$MemberSid,
        [Parameter()][AllowNull()][System.Management.Automation.PSCredential]$Credential
    )

    if (-not $PSCmdlet.ShouldProcess(('{0} on {1}' -f $MemberSid, $SourceHost), 'remove member')) {
        return [pscustomobject]@{ Ok = $false; Detail = 'not performed' }
    }

    $block = {
        param([string]$Group, [string]$Member)
        $sid = New-Object System.Security.Principal.SecurityIdentifier($Group)
        $name = $sid.Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
        try {
            Remove-LocalGroupMember -Group $name -Member $Member -ErrorAction Stop
            return 'removed'
        } catch {
            $adsi = [ADSI]("WinNT://./{0},group" -f $name)
            $adsi.Remove(("WinNT://{0}" -f $Member))
            return 'removed via ADSI'
        }
    }

    try {
        $parameter = @{
            ComputerName = $SourceHost
            ScriptBlock  = $block
            ArgumentList = @($GroupSid, $MemberSid)
            ErrorAction  = 'Stop'
        }
        if ($null -ne $Credential) { $parameter['Credential'] = $Credential }
        $outcome = Invoke-Command @parameter
        return [pscustomobject]@{ Ok = $true; Detail = [string]$outcome }
    } catch {
        return [pscustomobject]@{ Ok = $false; Detail = $_.Exception.Message }
    }
}

# ---------------------------------------------------------------------------
# Source liveness
# ---------------------------------------------------------------------------

function Update-GGSourceLiveness {
    <#
        Section 8 step 7. A source that stops forwarding is not a quiet source,
        it is a source whose silence now means nothing, so it is reported at
        three minutes rather than being left to look healthy.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Config,
        [Parameter()][int]$StaleMinutes = 3
    )

    $statePath = Join-Path $script:GGInstallRoot 'collector-liveness.json'
    $seen = @{}
    if (Test-Path -LiteralPath $statePath) {
        try {
            $parsed = ConvertFrom-Json -InputObject (Get-Content -LiteralPath $statePath -Raw) -ErrorAction Stop
            foreach ($property in $parsed.PSObject.Properties) { $seen[$property.Name] = [string]$property.Value }
        } catch {
            Write-Verbose 'liveness state unreadable, rebuilding'
        }
    }

    try {
        $events = Get-WinEvent -FilterHashtable @{
            LogName = 'ForwardedEvents'; StartTime = [datetime]::Now.AddMinutes(-1 * $StaleMinutes)
        } -MaxEvents 2000 -ErrorAction Stop
        foreach ($logEntry in $events) {
            $name = [string]$logEntry.MachineName
            if ($name) { $seen[$name] = [datetime]::UtcNow.ToString('o') }
        }
    } catch {
        Write-Verbose 'ForwardedEvents not readable this pass'
    }

    $stale = New-Object 'System.Collections.Generic.List[psobject]'
    $cutoff = [datetime]::UtcNow.AddMinutes(-1 * $StaleMinutes)
    foreach ($name in $seen.Keys) {
        $when = ConvertTo-GGCollectorTime -Text $seen[$name]
        if ($null -ne $when -and $when -lt $cutoff) {
            $stale.Add([pscustomobject]@{ SourceHost = $name; LastSeen = $when })
            Write-GGLog -Config $Config -Record (New-GGRecord -EventId 9011 -Tier 'action' -Severity 'high' -Field @{
                action     = 'liveness'
                targetHost = $name
                result     = ('stopped forwarding, last event {0}' -f $when.ToString('u'))
            })
        }
    }

    if ($PSCmdlet.ShouldProcess($statePath, 'write liveness state')) {
        try {
            Set-Content -LiteralPath $statePath -Value (ConvertTo-Json -InputObject $seen -Depth 3 -Compress) -Encoding UTF8
        } catch {
            Write-Verbose 'could not persist liveness state'
        }
    }

    return $stale.ToArray()
}

function ConvertTo-GGCollectorTime {
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter()][AllowNull()][string]$Text
    )

    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
    $parsed = [datetime]::MinValue
    $styles = [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor
              [System.Globalization.DateTimeStyles]::AssumeUniversal
    if ([datetime]::TryParse($Text, [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$parsed)) {
        return $parsed.ToUniversalTime()
    }
    return $null
}

# ---------------------------------------------------------------------------
# Main loop
# ---------------------------------------------------------------------------

function Invoke-GGCollectorPass {
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([int])]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Config,
        [Parameter(Mandatory = $true)][string]$RootPath,
        [Parameter()][AllowNull()][System.Management.Automation.PSCredential]$Credential,
        [Parameter()][switch]$EnforceMode,
        [Parameter()][AllowEmptyCollection()][string[]]$LimitToHost = @()
    )

    $events = @(Read-GGForwardedEvent -WithinSeconds 300)
    $acted = 0

    $selfSid = @(Get-GGSelfSid)
    foreach ($observed in $events) {
        # Resolved from the running identity, not assumed to be SYSTEM.
        if ($selfSid -contains $observed.SubjectSid) { continue }
        if ($LimitToHost.Count -gt 0 -and $LimitToHost -notcontains $observed.SourceHost.Split('.')[0]) { continue }

        $field = @{
            targetHost     = $observed.SourceHost
            groupSid       = $observed.GroupSid
            groupName      = $observed.GroupName
            memberSid      = $observed.MemberSid
            subjectSid     = $observed.SubjectSid
            subjectName    = $observed.SubjectName
            subjectLogonId = $observed.SubjectLogonId
            sourceEventId  = $observed.EventId
            mode           = 'dryrun'
        }
        if ($EnforceMode) { $field['mode'] = 'enforce' }

        $allowlist = Resolve-GGHostAllowlist -SourceHost $observed.SourceHost `
            -GroupSid $observed.GroupSid -RootPath $RootPath

        if (-not $allowlist.Resolved) {
            # Never fail open into unrestricted removal and never fail into
            # removing everything. No allowlist means alert only.
            Write-GGLog -Config $Config -Record (New-GGRecord -EventId 9007 -Tier 'action' -Severity 'high' -Field (
                $field + @{ result = 'no allowlist resolved for this host and group, alert only' }))
            continue
        }

        if ($allowlist.Allowed.Contains($observed.MemberSid)) { continue }

        Write-GGLog -Config $Config -Record (New-GGRecord -EventId 9001 -Tier 'handled' -Severity 'medium' -Field (
            $field + @{ result = 'unauthorized addition forwarded' }))

        if (-not $EnforceMode) {
            Write-GGLog -Config $Config -Record (New-GGRecord -EventId 9009 -Tier 'handled' -Severity 'medium' -Field (
                $field + @{ result = 'would remove over WinRM (dry run)' }))
            continue
        }

        $started = [datetime]::UtcNow
        $outcome = Remove-GGRemoteMember -SourceHost $observed.SourceHost -GroupSid $observed.GroupSid `
            -MemberSid $observed.MemberSid -Credential $Credential -Confirm:$false
        $elapsed = [int]([datetime]::UtcNow - $started).TotalMilliseconds

        if ($outcome.Ok) {
            $acted++
            Write-GGLog -Config $Config -Record (New-GGRecord -EventId 9002 -Tier 'handled' -Severity 'medium' -Field (
                $field + @{ result = $outcome.Detail; elapsedMs = $elapsed }))
            continue
        }

        # Confirm with a membership read before calling it a failure: Variant A
        # may already have removed the member, and a WinRM error on the removal
        # does not by itself mean the member is still there.
        $check = Test-GGRemoteMembership -SourceHost $observed.SourceHost -GroupSid $observed.GroupSid `
            -MemberSid $observed.MemberSid -Credential $Credential

        if ($check.Ok -and -not $check.Present) {
            Write-GGLog -Config $Config -Record (New-GGRecord -EventId 9002 -Tier 'handled' -Severity 'low' -Field (
                $field + @{ result = 'member already absent, Variant A likely acted first'; elapsedMs = $elapsed }))
            continue
        }

        # Do not retry indefinitely. A source that cannot be reached is an alert,
        # not a loop.
        Write-GGLog -Config $Config -Record (New-GGRecord -EventId 9003 -Tier 'action' -Severity 'high' -Field (
            $field + @{ result = ('remote removal failed: {0}' -f $outcome.Detail); elapsedMs = $elapsed }))
    }

    [void](Update-GGSourceLiveness -Config $Config -Confirm:$false)
    return $acted
}

# ---------------------------------------------------------------------------
# Install and verify
# ---------------------------------------------------------------------------

function Invoke-GGCollectorInstall {
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([int])]
    param(
        [Parameter(Mandatory = $true)][switch]$EnforceMode,
        [Parameter()][string]$TaskPrincipal = 'S-1-5-18'
    )

    if (-not (Test-Path -LiteralPath $script:GGInstallRoot)) {
        New-Item -ItemType Directory -Path $script:GGInstallRoot -Force | Out-Null
    }
    if (-not (Test-Path -LiteralPath $AllowlistRoot)) {
        New-Item -ItemType Directory -Path $AllowlistRoot -Force | Out-Null
    }

    try {
        if (-not [System.Diagnostics.EventLog]::SourceExists('GroupGuard')) {
            New-EventLog -LogName Application -Source 'GroupGuard' -ErrorAction Stop
        }
    } catch {
        Write-Warning ('event log source not created: {0}' -f $_.Exception.Message)
    }

    if ($PSCmdlet.ShouldProcess('Windows Event Collector', 'configure')) {
        & wecutil qc /q 2>&1 | Out-Null
        $subscription = Join-Path $PSScriptRoot 'GroupGuard-Subscription.xml'
        $secondary = Join-Path $PSScriptRoot 'GroupGuard-Subscription-Secondary.xml'
        foreach ($file in @($subscription, $secondary)) {
            if (Test-Path -LiteralPath $file) {
                & wecutil cs $file 2>&1 | Out-Null
                Write-GGOut ('subscription created from {0}' -f (Split-Path -Leaf $file))
            }
        }
    }

    $enforceArgument = ''
    if ($EnforceMode) { $enforceArgument = ' -Enforce' }
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' `
        -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -Mode Poll{1}' -f
            (Join-Path $script:GGInstallRoot 'GroupGuard-Collector.ps1'), $enforceArgument)
    $trigger = New-ScheduledTaskTrigger -Once -At ([datetime]::Now) `
        -RepetitionInterval ([timespan]::FromSeconds(60))
    $principal = New-ScheduledTaskPrincipal -UserId $TaskPrincipal -RunLevel Highest

    try {
        Register-ScheduledTask -TaskName $script:GGCollectorTask -Action $action -Trigger $trigger `
            -Principal $principal -Force -ErrorAction Stop | Out-Null
        Write-GGOut ('registered task {0}' -f $script:GGCollectorTask)
    } catch {
        Write-GGOut ('task registration failed: {0}' -f $_.Exception.Message)
        return 1
    }

    $mode = 'dry run'
    if ($EnforceMode) { $mode = 'enforce' }
    Write-GGOut ('collector installed, mode {0}, allowlist root {1}' -f $mode, $AllowlistRoot)
    if ($EnforceMode) {
        Write-GGOut 'enforcement is on here: confirm this host cannot run a local agent before leaving it that way'
    }
    return 0
}

function Invoke-GGCollectorVerify {
    [CmdletBinding()]
    [OutputType([int])]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', 'CredentialFile',
        Justification = 'A filesystem path to a DPAPI-protected file, never a secret.')]
    param(
        [Parameter()][string]$CredentialFile = ''
    )

    $failure = 0

    try {
        Get-WinEvent -LogName 'ForwardedEvents' -MaxEvents 1 -ErrorAction Stop | Out-Null
        Write-GGOut 'ok    ForwardedEvents readable'
    } catch {
        Write-GGOut 'FAIL  ForwardedEvents not readable or empty'
        $failure++
    }

    try {
        $subscriptions = & wecutil es 2>$null
        if ($subscriptions) {
            foreach ($name in $subscriptions) { Write-GGOut ('ok    subscription {0}' -f $name) }
        } else {
            Write-GGOut 'FAIL  no WEF subscription configured'
            $failure++
        }
    } catch {
        Write-GGOut 'FAIL  wecutil not available'
        $failure++
    }

    if (Test-Path -LiteralPath $AllowlistRoot) {
        $files = @(Get-ChildItem -LiteralPath $AllowlistRoot -Filter '*.json' -File -ErrorAction SilentlyContinue)
        Write-GGOut ('ok    allowlist root holds {0} file(s)' -f $files.Count)
        if ($files.Count -eq 0) {
            Write-GGOut 'FAIL  no allowlist, every event would resolve to alert-only'
            $failure++
        }
    } else {
        Write-GGOut 'FAIL  allowlist root missing'
        $failure++
    }

    if ($CredentialFile) {
        if ($null -ne (Get-GGCollectorCredential -FilePath $CredentialFile)) {
            Write-GGOut 'ok    credential decrypts for this account on this machine'
        } else {
            Write-GGOut 'FAIL  credential not usable, remediation would fail closed'
            $failure++
        }
    } else {
        Write-GGOut 'ok    no credential configured, collector is read-only'
    }

    if ($failure -gt 0) {
        Write-GGOut ('{0} check(s) failed' -f $failure)
        return 1
    }
    Write-GGOut 'all checks passed'
    return 0
}

# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

$exitCode = 0

try {
    $override = @{}
    if ($Enforce) { $override['enforcement.mode'] = 'enforce' }
    if ($DryRun)  { $override['enforcement.mode'] = 'dryrun' }
    $config = Get-GGConfig -FilePath $ConfigPath -Override $override -Refresh

    $enforcing = $false
    if (-not $DryRun) {
        $enforcing = ([string](Get-GGConfigValue -Config $config -Key 'enforcement.mode' -Fallback 'dryrun') -eq 'enforce')
    }

    [void]$Install; [void]$Uninstall; [void]$Verify; [void]$Report; [void]$CheckPrivilege

    $limit = @()
    if ($HostList -and (Test-Path -LiteralPath $HostList)) {
        $limit = @(Get-Content -LiteralPath $HostList | Where-Object { $_ -match '^[A-Za-z0-9_-]{1,63}$' })
    }

    switch ($PSCmdlet.ParameterSetName) {
        'Install' { $exitCode = Invoke-GGCollectorInstall -EnforceMode:$enforcing -TaskPrincipal $RunAsAccount }
        'Uninstall' {
            try {
                Unregister-ScheduledTask -TaskName $script:GGCollectorTask -Confirm:$false -ErrorAction Stop
                Write-GGOut ('removed task {0}' -f $script:GGCollectorTask)
            } catch {
                Write-Verbose 'collector task not present'
            }
            Write-GGOut 'WEF subscriptions left in place; remove them with wecutil ds if that is intended'
            $exitCode = 0
        }
        'Verify' { $exitCode = Invoke-GGCollectorVerify -CredentialFile $CredentialPath }
        'CheckPrivilege' {
            $report = Test-GGPrivilege -Role 'Collector'
            Write-GGOut ('role {0}, running as {1}' -f $report.Role, $report.Identity)
            Write-GGOut ''
            Write-GGOut 'REQUIRED'
            foreach ($line in $report.Required) { Write-GGOut ('  {0}' -f $line) }
            if ($report.Missing.Count -gt 0) {
                Write-GGOut ''; Write-GGOut 'MISSING'
                foreach ($line in $report.Missing) { Write-GGOut ('  {0}' -f $line) }
            }
            if ($report.Excess.Count -gt 0) {
                Write-GGOut ''; Write-GGOut 'EXCESS -- held but not needed, and this credential reaches every source host'
                foreach ($line in $report.Excess) { Write-GGOut ('  {0}' -f $line) }
            }
            $exitCode = 0
            if ($report.Missing.Count -gt 0) { $exitCode = 1 } elseif ($report.Excess.Count -gt 0) { $exitCode = 2 }
        }
        'Report' {
            $logPath = [string](Get-GGConfigValue -Config $config -Key 'sinks.file.path' -Fallback 'C:\ProgramData\gg\gg.log')
            Write-GGOut ('collector log: {0}, last {1}h' -f $logPath, $Hours)
            $exitCode = 0
        }
        default {
            $credential = Get-GGCollectorCredential -FilePath $CredentialPath
            if ($enforcing -and $null -eq $credential) {
                Write-GGOut 'enforcement requested but no usable credential; continuing read-only'
                $enforcing = $false
            }
            # Trigger and Poll run the same pass. What differs is what starts
            # it: an event subscription on ForwardedEvents, or the 60-second
            # task that exists so a missed subscription is not a silent gap.
            $runMode = 'Poll'
            if ($PSBoundParameters.ContainsKey('Mode')) { $runMode = $Mode }
            $acted = Invoke-GGCollectorPass -Config $config -RootPath $AllowlistRoot `
                -Credential $credential -EnforceMode:$enforcing -LimitToHost $limit -Confirm:$false
            Write-Verbose ('collector {0} pass acted on {1} member(s)' -f $runMode, $acted)
            $exitCode = 0
        }
    }
} catch {
    Write-Error ('collector failed: {0}' -f $_.Exception.Message)
    $exitCode = 1
}

exit $exitCode
