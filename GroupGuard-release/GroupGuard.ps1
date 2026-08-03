<#
    GroupGuard Variant A, local agent entry point.

    Tier 1 of section 0: three scheduled tasks (GG-Trigger, GG-Reconcile,
    GG-Watchdog), the File allowlist provider, baseline capture, -Verify,
    heartbeat, protected SIDs including automatic service-identity discovery,
    re-entry path monitoring, and the section 11.2 log schema across the
    console, file, event log and syslog sinks.

    Layer 1 is registered as GG-Policy: the Restricted Groups policy is derived
    from the baseline by -ExportPolicy and reapplied by secedit on its own
    cadence, with no script deciding membership. The reconcile loop remains
    authoritative; the event trigger is an optimization that can miss events
    whenever the Task Scheduler service is stopped.

    -DryRun is the default. Live removal requires -Enforce.
#>

[CmdletBinding(SupportsShouldProcess = $true, DefaultParameterSetName = 'Reconcile')]
param(
    [Parameter(ParameterSetName = 'Install')]
    [switch]$Install,

    [Parameter(ParameterSetName = 'Uninstall')]
    [switch]$Uninstall,

    [Parameter(ParameterSetName = 'Baseline')]
    [switch]$Baseline,

    [Parameter(ParameterSetName = 'Baseline')]
    [Parameter(ParameterSetName = 'QuickStart')]
    [switch]$Force,

    [Parameter(ParameterSetName = 'Discover')]
    [switch]$Discover,

    # One name for one notion. A parameter may belong to several sets, so the
    # lookback window is -Hours everywhere rather than -Hours here and
    # a different name on the collector.
    [Parameter(ParameterSetName = 'Discover')]
    [Parameter(ParameterSetName = 'Report')]
    [int]$Hours = 24,

    [Parameter(ParameterSetName = 'Run', Mandatory = $true)]
    [ValidateSet('Trigger', 'Reconcile', 'Watchdog', 'Service', 'Policy')]
    [string]$Mode,

    # Bounded service run for testing; 0 means run until stopped, as a service.
    [Parameter(ParameterSetName = 'Run')]
    [int]$ServiceMaxSeconds = 0,

    [Parameter(ParameterSetName = 'Verify')]
    [switch]$Verify,

    [Parameter(ParameterSetName = 'Report')]
    [switch]$Report,

    [Parameter(ParameterSetName = 'HealthCheck')]
    [switch]$HealthCheck,

    [Parameter(ParameterSetName = 'ShowConfig')]
    [switch]$ShowConfig,

    [Parameter(ParameterSetName = 'SetConfig', Mandatory = $true)]
    [string]$SetConfig,

    [Parameter(ParameterSetName = 'TestConfig')]
    [switch]$TestConfig,

    [Parameter(ParameterSetName = 'CheckPrivilege')]
    [switch]$CheckPrivilege,

    [Parameter(ParameterSetName = 'QuickStart')]
    [switch]$QuickStart,

    [Parameter(ParameterSetName = 'CheckCompat')]
    [switch]$CheckCompat,

    [Parameter(ParameterSetName = 'ExportPolicy')]
    [switch]$ExportPolicy,

    [Parameter(ParameterSetName = 'Rollback')]
    [switch]$Rollback,

    [Parameter(ParameterSetName = 'Rollback')]
    [datetime]$Since,

    [Parameter(ParameterSetName = 'Rollback')]
    [int]$Id = 0,

    [Parameter(ParameterSetName = 'Rollback')]
    [switch]$All,

    [Parameter(ParameterSetName = 'AllowSid', Mandatory = $true)]
    [string]$AllowSid,

    [Parameter(ParameterSetName = 'DenySid', Mandatory = $true)]
    [string]$DenySid,

    [Parameter(ParameterSetName = 'AllowSid', Mandatory = $true)]
    [Parameter(ParameterSetName = 'DenySid', Mandatory = $true)]
    [string]$ForGroup,

    # SIDs to keep regardless of how they look. Use it when you already know an
    # account is legitimate and do not want to read it off the screen again.
    [Parameter(ParameterSetName = 'QuickStart')]
    [string[]]$KeepSid = @(),

    # The task principal. Defaults to SYSTEM because that is what a scheduled
    # task gets by default, but a dedicated account that is a member of local
    # Administrators is preferable: its actions are attributable in the Security
    # log and it can be disabled without touching SYSTEM.
    [string]$RunAsAccount = 'S-1-5-18',

    [switch]$Enforce,

    [switch]$DryRun,

    # Tier 2: also install GroupGuardSvc for a second, Task-Scheduler-independent
    # execution path with mutual supervision (section 6.6).
    [Parameter(ParameterSetName = 'Install')]
    [switch]$WithService,

    # By default the service runs as the passwordless virtual account
    # NT SERVICE\GroupGuardSvc. This switch uses a dedicated local account with a
    # generated password instead. Never LocalSystem either way.
    [Parameter(ParameterSetName = 'Install')]
    [switch]$ServicePassword,

    [string[]]$AllowedSids = @(),

    [string[]]$ProtectedSids = @(),

    [string]$Beacon = '',

    [string]$SyslogServer = '',

    [int]$SyslogPort = 0,

    [ValidateSet('udp', 'tcp', 'tls')]
    [string]$SyslogProtocol = '',

    [string]$ConfigPath = 'C:\ProgramData\gg\groupguard.config.json',

    # Overridable so the tool works where ProgramData has been relocated, and so
    # the section 14 tests can run against a throwaway path.
    [string]$InstallRoot = 'C:\ProgramData\gg',

    [string]$CorePath = ''
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

$script:GGInstallRoot = $InstallRoot
$script:GGTaskName = @('GG-Trigger', 'GG-Reconcile', 'GG-Watchdog', 'GG-Policy')

if (-not $CorePath) { $CorePath = Join-Path $PSScriptRoot 'GroupGuard.Core.ps1' }
if (-not (Test-Path -LiteralPath $CorePath)) {
    throw ('shared core not found: {0}' -f $CorePath)
}
. $CorePath

# The core keeps its own copy for the runtime state path; both are dot-sourced
# into this scope, so the override has to reach both.
$script:GGRoot = $InstallRoot

# ---------------------------------------------------------------------------
# Console output
# ---------------------------------------------------------------------------

function Write-GGOut {
    <#
        Operator-facing text goes to the host, never to the pipeline. Every
        Invoke-GG* verb below returns its exit code as its only pipeline output,
        so a Write-GGOut here would be captured into that return value and the
        text would never reach the screen.
    #>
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
# Configuration assembly
# ---------------------------------------------------------------------------

function Get-GGEffectiveConfig {
    <#
        Builds the CLI override table. Section 12.1: a CLI parameter always
        wins over the file, which always wins over the profile preset and the
        compiled defaults.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter()][switch]$EnforceRequested,
        [Parameter()][switch]$DryRunRequested,
        [Parameter()][AllowEmptyCollection()][string[]]$ProtectedSid = @(),
        [Parameter()][string]$SyslogHost = '',
        [Parameter()][int]$SyslogPortNumber = 0,
        [Parameter()][string]$SyslogTransport = '',
        [Parameter()][string]$BeaconZone = ''
    )

    $override = @{}
    if ($EnforceRequested) { $override['enforcement.mode'] = 'enforce' }
    if ($DryRunRequested)  { $override['enforcement.mode'] = 'dryrun' }
    if ($ProtectedSid.Count -gt 0) { $override['protectedSids'] = $ProtectedSid }
    if ($SyslogHost) {
        $override['sinks.syslog.enabled'] = $true
        $override['sinks.syslog.server'] = $SyslogHost
    }
    if ($SyslogPortNumber -gt 0) { $override['sinks.syslog.port'] = $SyslogPortNumber }
    if ($SyslogTransport)        { $override['sinks.syslog.protocol'] = $SyslogTransport }
    if ($BeaconZone) {
        $override['sinks.dns.enabled'] = $true
        $override['sinks.dns.zone'] = $BeaconZone
    }

    return (Get-GGConfig -FilePath $FilePath -Override $override -Refresh)
}

function Test-GGEnforcing {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Config,
        [Parameter()][switch]$DryRunRequested
    )

    # -DryRun is the default and an explicit -DryRun always wins, so an operator
    # cannot arm the tool by accident through a stale config file.
    if ($DryRunRequested) { return $false }
    return ([string](Get-GGConfigValue -Config $Config -Key 'enforcement.mode' -Fallback 'dryrun') -eq 'enforce')
}

# ---------------------------------------------------------------------------
# Install
# ---------------------------------------------------------------------------

function Set-GGDirectoryAcl {
    <#
        Section 15: C:\ProgramData\gg requires an explicit ACL. Inheritance is
        disabled rather than relied upon, because the parent grants Users write
        access to subdirectories they create.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string]$DirectoryPath
    )

    if (-not $PSCmdlet.ShouldProcess($DirectoryPath, 'apply explicit ACL')) { return }

    $acl = Get-Acl -LiteralPath $DirectoryPath
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($rule in @($acl.Access)) { [void]$acl.RemoveAccessRule($rule) }

    # Built from SIDs, never from account names. "NT AUTHORITY\SYSTEM" and
    # "BUILTIN\Administrators" are English strings that do not translate on a
    # localized host -- on French Windows the accounts are "Systeme" and
    # "Administrateurs" -- and FileSystemAccessRule throws when it cannot
    # resolve the name. The SID is the same in every locale, which is the whole
    # reason the rest of the tool is driven by SID.
    foreach ($sidValue in @('S-1-5-18', 'S-1-5-32-544')) {
        $sid = New-Object System.Security.Principal.SecurityIdentifier($sidValue)
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            $sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $acl.AddAccessRule($rule)
    }

    # Authenticated users read, and only read. What this directory has to
    # protect is integrity: nobody without administrator rights may change the
    # agent, its baseline or its log. Reading is a different question, and
    # answering it with "elevate first" would make the read plane unusable for
    # the person watching the host, which is who it is for. An adversary who
    # can read this already sees group membership by asking Windows for it.
    $readers = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-11')
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
                $readers, 'ReadAndExecute', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))

    Set-Acl -LiteralPath $DirectoryPath -AclObject $acl
}

function Export-GGPolicy {
    <#
        Section 6, Layer 1. Writes the Restricted Groups INF from the baseline,
        by SID, and records its hash in two places.

        Restricted Groups replaces membership wholesale: every member that
        belongs is listed here or it is removed on the next application. That is
        the whole value -- it needs no script running -- and the whole danger, so
        the file is derived from the baseline and never hand-written, and only
        groups the baseline marks for removal are included. A group held at
        alert-only must not be emptied by a policy the operator did not ask for.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)][hashtable]$BaselineData,
        [Parameter()][string]$PolicyPath = ''
    )

    if (-not $PolicyPath) { $PolicyPath = Join-Path $script:GGInstallRoot 'restricted.inf' }
    if (-not $PSCmdlet.ShouldProcess($PolicyPath, 'write the Layer 1 policy from the baseline')) { return $false }

    if (-not $BaselineData.ContainsKey('groups')) {
        Write-GGOut 'no baseline to derive the policy from; run -Baseline first'
        return $false
    }

    $lines = New-Object 'System.Collections.Generic.List[string]'
    $lines.Add('[Unicode]')
    $lines.Add('Unicode=yes')
    $lines.Add('[Version]')
    $lines.Add('signature="$CHICAGO$"')
    $lines.Add('Revision=1')
    $lines.Add('[Group Membership]')

    $written = 0
    foreach ($groupSid in $BaselineData['groups'].Keys) {
        $entry = $BaselineData['groups'][$groupSid]
        $action = 'remove'
        if ($entry.ContainsKey('action')) { $action = [string]$entry['action'] }
        if ($action -ne 'remove') { continue }

        $members = @()
        foreach ($sid in @($entry['allowed'])) {
            if ([string]$sid) { $members += ('*{0}' -f [string]$sid) }
        }

        # Memberof is emitted empty on purpose: this policy states what the
        # group contains, never what it is nested into.
        $lines.Add(('*{0}__Memberof =' -f $groupSid))
        $lines.Add(('*{0}__Members = {1}' -f $groupSid, ($members -join ',')))
        $written++
    }

    if ($written -eq 0) {
        Write-GGOut 'baseline marks no group for removal; no policy written'
        return $false
    }

    Set-Content -LiteralPath $PolicyPath -Value $lines -Encoding Unicode
    $hash = (Get-FileHash -LiteralPath $PolicyPath -Algorithm SHA256).Hash

    # Two locations, because the file is an enforcement input and therefore a
    # target: an adversary who edits it turns Layer 1 into an enforcement engine
    # for their own membership list, reapplied every two minutes by us.
    Set-Content -LiteralPath (Join-Path $script:GGInstallRoot 'restricted.sha256') -Value $hash -Encoding ASCII
    Set-Content -LiteralPath (Get-GGStatePath -Name 'restricted.sha256') -Value $hash -Encoding ASCII

    Write-GGOut ('policy written for {0} group(s), sha256 {1}' -f $written, $hash.Substring(0, 16))
    return $true
}

function Test-GGPolicyIntegrity {
    <#
        True when the policy on disk still matches both recorded hashes. Either
        copy disagreeing is enough to reject it: the point of two locations is
        that an adversary has to find both.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter()][string]$PolicyPath = ''
    )

    if (-not $PolicyPath) { $PolicyPath = Join-Path $script:GGInstallRoot 'restricted.inf' }
    if (-not (Test-Path -LiteralPath $PolicyPath)) { return $false }

    $recorded = @()
    foreach ($candidate in @((Join-Path $script:GGInstallRoot 'restricted.sha256'),
            (Get-GGStatePath -Name 'restricted.sha256'))) {
        if (Test-Path -LiteralPath $candidate) {
            $recorded += ([string](Get-Content -LiteralPath $candidate -Raw)).Trim()
        }
    }
    if ($recorded.Count -eq 0) { return $false }

    $actual = (Get-FileHash -LiteralPath $PolicyPath -Algorithm SHA256).Hash
    foreach ($value in $recorded) {
        if ($value -ne $actual) { return $false }
    }
    return $true
}

function Invoke-GGPolicyMode {
    <#
        The GG-Policy task. Verifies the policy against its recorded hashes,
        regenerates it from the baseline when they disagree, and applies it with
        secedit. No PowerShell logic decides membership here: that is the point
        of Layer 1, which keeps working when every script on the host has been
        stopped.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([int])]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Config,
        [Parameter(Mandatory = $true)][hashtable]$BaselineData,
        [Parameter()][switch]$DryRunRequested
    )

    if (-not $PSCmdlet.ShouldProcess('local group policy', 'apply Restricted Groups')) { return 1 }

    $policyPath = Join-Path $script:GGInstallRoot 'restricted.inf'

    if (-not (Test-GGPolicyIntegrity -PolicyPath $policyPath)) {
        $reason = 'policy missing'
        if (Test-Path -LiteralPath $policyPath) { $reason = 'policy hash mismatch' }
        [void](Export-GGPolicy -BaselineData $BaselineData -PolicyPath $policyPath -Confirm:$false)
        Write-GGLog -Config $Config -Record (New-GGRecord -EventId 9013 -Tier 'action' -Severity 'high' -Field @{
                component = 'layer1Policy'
                result    = 'policy regenerated from the baseline'
                reason    = $reason
            })
    }

    if (-not (Test-Path -LiteralPath $policyPath)) { return 1 }

    if (-not (Test-GGEnforcing -Config $Config -DryRunRequested:$DryRunRequested)) {
        Write-GGLog -Config $Config -Record (New-GGRecord -EventId 9009 -Tier 'noise' -Severity 'low' -Field @{
                component = 'layer1Policy'
                result    = 'policy application simulated, dry run'
            })
        return 0
    }

    $dbPath = Join-Path $script:GGInstallRoot 'gg.sdb'
    $code = Invoke-GGNative -FilePath 'secedit.exe' -ArgumentList @(
        '/configure', '/db', $dbPath, '/cfg', $policyPath, '/areas', 'GROUP_MGMT', '/quiet')
    if ($code -ne 0) {
        Write-GGLog -Config $Config -Record (New-GGRecord -EventId 9014 -Tier 'action' -Severity 'medium' -Field @{
                component = 'layer1Policy'
                result    = 'secedit did not apply the policy'
                exitCode  = $code
            })
        return 1
    }
    return 0
}

function Install-GGAuditPolicy {
    <#
        Section 4.3. The previous policy is backed up first so -Uninstall can
        put the host back the way it was found.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()

    if (-not $PSCmdlet.ShouldProcess('local audit policy', 'enable required subcategories')) { return }

    $backup = Join-Path $script:GGInstallRoot 'auditpol.pre.csv'
    if (-not (Test-Path -LiteralPath $backup)) {
        [void](Invoke-GGNative -FilePath 'auditpol.exe' -ArgumentList @('/backup', ('/file:{0}' -f $backup)))
    }

    foreach ($name in $script:GGAuditSubcategory.Keys) {
        if (-not (Enable-GGAuditSubcategory -Guid $script:GGAuditSubcategory[$name] -Confirm:$false)) {
            Write-Warning ('audit subcategory not enabled: {0}' -f $name)
        }
    }

    # A Security log that wraps in minutes under load defeats the trigger path.
    [void](Invoke-GGNative -FilePath 'wevtutil.exe' -ArgumentList @('sl', 'Security', '/ms:200000000'))

    # 5136 is domain-controller only and additionally needs a SACL on the
    # relevant AD objects; without it the identity checks fall back to polling.
    try {
        $product = (Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).ProductType
        if ($product -eq 2) {
            [void](Enable-GGAuditSubcategory -Guid $script:GGAuditDirectoryChanges -Confirm:$false)
        }
    } catch {
        Write-Verbose 'product type not readable, skipping DC-only audit subcategory'
    }
}

function Test-GGAuditPolicy {
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    return (Test-GGAuditSubcategory -Guid $script:GGAuditSubcategory['Security Group Management'])
}

function Save-GGReferenceCopy {
    <#
        Section 4.6 remediation needs a source that is not the file being
        attacked, so the accessibility binaries and their hashes are copied
        under the tool's own path at install time.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()

    $reference = Join-Path $script:GGInstallRoot 'reference'
    if (-not $PSCmdlet.ShouldProcess($reference, 'capture reference copies')) { return }
    if (-not (Test-Path -LiteralPath $reference)) {
        New-Item -ItemType Directory -Path $reference -Force | Out-Null
    }

    foreach ($directory in @("$env:SystemRoot\System32", "$env:SystemRoot\SysWOW64")) {
        if (-not (Test-Path -LiteralPath $directory)) { continue }
        $flavour = Split-Path -Leaf $directory

        foreach ($binary in $script:GGAccessibilityBinary) {
            $source = Join-Path $directory $binary
            if (-not (Test-Path -LiteralPath $source)) { continue }
            try {
                Copy-Item -LiteralPath $source -Destination (Join-Path $reference ('{0}.{1}' -f $flavour, $binary)) -Force
                $hash = (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash
                Set-Content -LiteralPath (Join-Path $reference ('{0}.{1}.sha256' -f $flavour, $binary)) -Value $hash -Encoding UTF8
            } catch {
                Write-Warning ('could not capture reference for {0}: {1}' -f $source, $_.Exception.Message)
            }
        }
    }
}

function New-GGTaskXml {
    <#
        Registered from XML because New-ScheduledTaskTrigger cannot express an
        XPath event subscription, and because the Task Scheduler UI enforces a
        one-minute minimum repetition that the schema itself does not.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Builds an XML string. Registration is the state change and it is guarded in Register-GGTask.')]
    param(
        [Parameter(Mandatory = $true)][string]$TaskName,
        [Parameter(Mandatory = $true)][string]$Arguments,
        [Parameter(Mandatory = $true)][string]$Principal,
        [Parameter()][string]$Interval = '',
        [Parameter()][switch]$EventTrigger
    )

    $subscription = @'
&lt;QueryList&gt;&lt;Query Id="0" Path="Security"&gt;&lt;Select Path="Security"&gt;*[System[(EventID=4728 or EventID=4732 or EventID=4756 or EventID=4720 or EventID=4765 or EventID=1102 or EventID=4719)]]&lt;/Select&gt;&lt;/Query&gt;&lt;/QueryList&gt;
'@

    $triggerXml = '<BootTrigger><Enabled>true</Enabled></BootTrigger>'
    if ($EventTrigger) {
        $triggerXml += ('<EventTrigger><Enabled>true</Enabled><Subscription>{0}</Subscription></EventTrigger>' -f $subscription.Trim())
    }
    if ($Interval) {
        $triggerXml += ('<TimeTrigger><StartBoundary>2026-01-01T00:00:00</StartBoundary><Enabled>true</Enabled><Repetition><Interval>{0}</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition></TimeTrigger>' -f $Interval)
    }

    return @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>GroupGuard $TaskName</Description>
  </RegistrationInfo>
  <Triggers>$triggerXml</Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>$Principal</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>5</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>powershell.exe</Command>
      <Arguments>$Arguments</Arguments>
    </Exec>
  </Actions>
</Task>
"@
}

function Register-GGTask {
    <#
        Task registration from XML can fail without an obvious error, and a
        repetition interval below one minute is exactly the case that silently
        does not take, so the registered object is read back and the actual
        interval compared to the requested one.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)][string]$TaskName,
        [Parameter(Mandatory = $true)][string]$Xml,
        [Parameter()][string]$ExpectInterval = ''
    )

    if (-not $PSCmdlet.ShouldProcess($TaskName, 'register scheduled task')) { return $false }

    try {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
        $registered = Register-ScheduledTask -TaskName $TaskName -Xml $Xml -Force -ErrorAction Stop
        if ($null -eq $registered) {
            Write-Warning ('{0}: registration returned nothing' -f $TaskName)
            return $false
        }
    } catch {
        Write-Warning ('{0}: registration failed: {1}' -f $TaskName, $_.Exception.Message)
        return $false
    }

    if ($ExpectInterval) {
        try {
            $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop
            $actual = @($task.Triggers | Where-Object { $_.Repetition -and $_.Repetition.Interval })
            if ($actual.Count -eq 0 -or $actual[0].Repetition.Interval -ne $ExpectInterval) {
                Write-Warning ('{0}: repetition did not take, requested {1}' -f $TaskName, $ExpectInterval)
                return $false
            }
        } catch {
            Write-Warning ('{0}: could not read back the registered task' -f $TaskName)
            return $false
        }
    }
    return $true
}

function ConvertTo-GGTaskInterval {
    <#
        Task Scheduler rejects any repetition interval below one minute at
        registration on Windows 10 1809 and later, contrary to the older belief
        that only the UI enforced it. Confirmed on Windows 11 26100: PT20S and
        PT30S are both refused, PT1M is the floor.

        So the registered interval is clamped to the floor, and a sub-minute
        cadence is honoured by the run mode looping internally within its minute.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)][int]$Seconds
    )

    if ($Seconds -lt 60) { return 'PT1M' }
    if ($Seconds % 60 -eq 0) { return ('PT{0}M' -f ($Seconds / 60)) }
    return ('PT{0}S' -f $Seconds)
}

function Install-GGTask {
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Config,
        [Parameter(Mandatory = $true)][string]$ConfigFile,
        [Parameter()][string]$TaskPrincipal = 'S-1-5-18',
        [Parameter()][switch]$DryRunRequested
    )

    $script = Join-Path $script:GGInstallRoot 'GroupGuard.ps1'
    $common = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}"' -f $script

    # The task fires as a fresh process with none of the caller's parameters, so
    # a non-default install root or config path has to be written into the task
    # arguments. Without this the running agent silently reads the default
    # C:\ProgramData\gg while the operator installed somewhere else, and every
    # loop runs against the wrong baseline.
    $common += ' -InstallRoot "{0}"' -f $script:GGInstallRoot
    $common += ' -ConfigPath "{0}"' -f $ConfigFile

    $enforce = ''
    if (Test-GGEnforcing -Config $Config -DryRunRequested:$DryRunRequested) { $enforce = ' -Enforce' }

    $reconcileSeconds = [int](Get-GGConfigValue -Config $Config -Key 'intervals.reconcileSeconds' -Fallback 20)
    $watchdogSeconds = [int](Get-GGConfigValue -Config $Config -Key 'intervals.watchdogSeconds' -Fallback 60)
    $policySeconds = [int](Get-GGConfigValue -Config $Config -Key 'intervals.policySeconds' -Fallback 120)

    $ok = $true
    $ok = (Register-GGTask -TaskName 'GG-Trigger' -Xml (New-GGTaskXml -TaskName 'GG-Trigger' `
            -Arguments ('{0} -Mode Trigger{1}' -f $common, $enforce) -Principal $TaskPrincipal -EventTrigger)) -and $ok

    $ok = (Register-GGTask -TaskName 'GG-Reconcile' -Xml (New-GGTaskXml -TaskName 'GG-Reconcile' `
            -Arguments ('{0} -Mode Reconcile{1}' -f $common, $enforce) -Principal $TaskPrincipal `
            -Interval (ConvertTo-GGTaskInterval -Seconds $reconcileSeconds)) `
            -ExpectInterval (ConvertTo-GGTaskInterval -Seconds $reconcileSeconds)) -and $ok

    $ok = (Register-GGTask -TaskName 'GG-Watchdog' -Xml (New-GGTaskXml -TaskName 'GG-Watchdog' `
            -Arguments ('{0} -Mode Watchdog{1}' -f $common, $enforce) -Principal $TaskPrincipal `
            -Interval (ConvertTo-GGTaskInterval -Seconds $watchdogSeconds)) `
            -ExpectInterval (ConvertTo-GGTaskInterval -Seconds $watchdogSeconds)) -and $ok

    # Layer 1. It runs on its own cadence and needs no script to be alive
    # between applications, which is what makes it the layer that survives
    # everything above it being killed.
    $ok = (Register-GGTask -TaskName 'GG-Policy' -Xml (New-GGTaskXml -TaskName 'GG-Policy' `
            -Arguments ('{0} -Mode Policy{1}' -f $common, $enforce) -Principal $TaskPrincipal `
            -Interval (ConvertTo-GGTaskInterval -Seconds $policySeconds)) `
            -ExpectInterval (ConvertTo-GGTaskInterval -Seconds $policySeconds)) -and $ok

    return $ok
}

function Invoke-GGInstall {
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([int])]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Config,
        [Parameter(Mandatory = $true)][string]$ConfigFile,
        [Parameter()][string]$TaskPrincipal = 'S-1-5-18',
        [Parameter()][switch]$DryRunRequested,
        [Parameter()][switch]$WithServiceRequested,
        [Parameter()][switch]$DedicatedServiceAccount
    )

    if (-not (Test-Path -LiteralPath $script:GGInstallRoot)) {
        New-Item -ItemType Directory -Path $script:GGInstallRoot -Force | Out-Null
    }
    Set-GGDirectoryAcl -DirectoryPath $script:GGInstallRoot

    try {
        if (-not [System.Diagnostics.EventLog]::SourceExists('GroupGuard')) {
            New-EventLog -LogName Application -Source 'GroupGuard' -ErrorAction Stop
        }
    } catch {
        Write-Warning ('event log source not created: {0}' -f $_.Exception.Message)
    }

    # Install is idempotent, including copying the running scripts into place.
    foreach ($file in @('GroupGuard.ps1', 'GroupGuard.Core.ps1')) {
        $source = Join-Path $PSScriptRoot $file
        $target = Join-Path $script:GGInstallRoot $file
        if ((Test-Path -LiteralPath $source) -and ($source -ne $target)) {
            Copy-Item -LiteralPath $source -Destination $target -Force
        }
    }

    if (-not (Test-Path -LiteralPath $ConfigFile)) {
        $default = Join-Path $PSScriptRoot 'groupguard.config.json'
        if (Test-Path -LiteralPath $default) { Copy-Item -LiteralPath $default -Destination $ConfigFile -Force }
    }

    Install-GGAuditPolicy
    Save-GGReferenceCopy

    # Layer 1 needs its policy on disk before GG-Policy first fires. Without a
    # baseline there is nothing to derive it from, and the task regenerates it
    # on its first run once one exists.
    $baselineFile = Join-Path $script:GGInstallRoot 'baseline.json'
    if (Test-Path -LiteralPath $baselineFile) {
        [void](Export-GGPolicy -BaselineData (Import-GGBaseline -FilePath $baselineFile) -Confirm:$false)
    }

    $ok = Install-GGTask -Config $Config -ConfigFile $ConfigFile -TaskPrincipal $TaskPrincipal -DryRunRequested:$DryRunRequested

    if ($WithServiceRequested) {
        [void](Install-GGService -EnforceMode:(Test-GGEnforcing -Config $Config -DryRunRequested:$DryRunRequested) `
            -DedicatedAccount:$DedicatedServiceAccount)
    }

    $mode = 'dry run'
    if (Test-GGEnforcing -Config $Config -DryRunRequested:$DryRunRequested) { $mode = 'enforce' }
    Write-GGOut ('installed under {0}, mode {1}, tasks {2}' -f $script:GGInstallRoot, $mode, ($script:GGTaskName -join ' '))
    if (-not $ok) {
        Write-GGOut 'one or more tasks did not register as requested, run -Verify'
        return 1
    }
    return 0
}

function Remove-GGServiceIdentity {
    <#
        Takes the service identity back out of local Administrators, out of the
        baseline allowlist, and deletes the dedicated account if that is the one
        that was used.

        Without this, uninstall leaves behind exactly what this tool exists to
        find: a privileged account nobody is watching. The dedicated path is the
        worse of the two -- a real local account, in Administrators, holding "log
        on as a service", with a random password that only the LSA knows, on a
        host that no longer has an agent looking at group membership.

        Only the two names this script creates are ever touched. An identity an
        operator put there by hand is theirs, not ours.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter()][AllowEmptyString()][string]$IdentityKind = ''
    )

    if ([string]::IsNullOrWhiteSpace($IdentityKind)) { return }

    $identity = 'NT SERVICE\GroupGuardSvc'
    if ($IdentityKind -eq 'account') { $identity = '{0}\{1}' -f $env:COMPUTERNAME, 'gg_svc' }

    if (-not $PSCmdlet.ShouldProcess($identity, 'remove service identity')) { return }

    $sid = Resolve-GGPrincipalToSid -Principal $identity
    $adminGroup = Resolve-GGGroupName -GroupSid 'S-1-5-32-544'

    # Out of the allowlist first. Removing it from the group while it is still
    # allowlisted is harmless, but leaving a dangling allowlist entry behind on
    # a reinstall would re-authorize a name before anyone had chosen to.
    $baselineFile = Join-Path $script:GGInstallRoot 'baseline.json'
    if ((Test-Path -LiteralPath $baselineFile) -and -not [string]::IsNullOrWhiteSpace($sid)) {
        try {
            [void](Edit-GGAllowlist -Operation 'remove' -GroupSid 'S-1-5-32-544' `
                    -Principal $sid -BaselineFile $baselineFile -Confirm:$false)
        } catch {
            Write-Verbose ('allowlist entry for {0} not removed: {1}' -f $identity, $_.Exception.Message)
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($adminGroup)) {
        [void](Invoke-GGNative -FilePath 'net.exe' -ArgumentList @(
                'localgroup', $adminGroup, $identity, '/delete'))
    }

    if ($IdentityKind -eq 'account') {
        try {
            Remove-LocalUser -Name 'gg_svc' -ErrorAction Stop
            Write-GGOut 'removed the dedicated service account gg_svc'
        } catch {
            Write-Verbose ('gg_svc not removed: {0}' -f $_.Exception.Message)
        }
    } else {
        Write-GGOut ('removed {0} from {1}' -f $identity, $adminGroup)
    }

    # The "log on as a service" right is deliberately left alone. Its holder no
    # longer exists, so the entry grants nothing, and rewriting a privilege list
    # is the operation that damaged a host once already.
}

function Invoke-GGUninstall {
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([int])]
    param()

    foreach ($name in $script:GGTaskName) {
        try {
            Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction Stop
            Write-GGOut ('removed task {0}' -f $name)
        } catch {
            Write-Verbose ('task not present: {0}' -f $name)
        }
    }

    # Which identity the service ran under has to be read before the marker is
    # removed, because it is the only record of it.
    $markerPath = Join-Path $script:GGInstallRoot 'service.enabled'
    $identityKind = ''
    if (Test-Path -LiteralPath $markerPath) {
        $identityKind = ([string](Get-Content -LiteralPath $markerPath -ErrorAction SilentlyContinue)).Trim()
    }

    # Remove the marker first so the watchdog does not recreate the service
    # between the stop and the delete.
    Remove-Item -LiteralPath $markerPath -Force -ErrorAction SilentlyContinue

    # sc.exe query rather than Get-Service, for the reason given in
    # Install-GGService: an undisposed ServiceController holds a handle open and
    # turns the delete below into "marked for deletion".
    if ((Invoke-GGNative -FilePath 'sc.exe' -ArgumentList @('query', 'GroupGuardSvc')) -eq 0) {
        if (-not (Stop-GGServiceProcess -TimeoutSeconds 30 -Confirm:$false)) {
            Write-GGOut 'a service loop process is still running, check it by hand'
        }
        $deleted = (Invoke-GGNative -FilePath 'sc.exe' -ArgumentList @('delete', 'GroupGuardSvc'))
        if ($deleted -eq 0) {
            Write-GGOut 'removed service GroupGuardSvc'
        } else {
            Write-GGOut ('sc delete returned {0}, the service is still registered' -f $deleted)
        }
    }

    Remove-GGServiceIdentity -IdentityKind $identityKind

    $backup = Join-Path $script:GGInstallRoot 'auditpol.pre.csv'
    if ((Test-Path -LiteralPath $backup) -and $PSCmdlet.ShouldProcess('local audit policy', 'restore pre-install state')) {
        [void](Invoke-GGNative -FilePath 'auditpol.exe' -ArgumentList @('/restore', ('/file:{0}' -f $backup)))
        Write-GGOut 'audit policy restored from pre-install backup'
    }

    # Logs, baseline and reference copies are left in place: they are the record
    # of what happened, and uninstall is not the moment to destroy it.
    Write-GGOut ('logs and baseline left under {0}' -f $script:GGInstallRoot)
    return 0
}

# ---------------------------------------------------------------------------
# Baseline and discovery
# ---------------------------------------------------------------------------

function Invoke-GGBaseline {
    <#
        Section 9.3 step 2. The captured set is printed and confirmed before it
        is written, because a pre-existing unauthorized member would otherwise
        be baked in as legitimate and the tool would then defend it.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([int])]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Config,
        [Parameter()][switch]$NoConfirm
    )

    $depth = [int](Get-GGConfigValue -Config $Config -Key 'enforcement.recurseDepth' -Fallback 3)
    $captured = @{}

    Write-GGOut ('baseline capture on {0}' -f $env:COMPUTERNAME)
    foreach ($group in (Get-GGMonitoredGroup)) {
        $members = @(Get-GGGroupMember -GroupSid $group.Sid -Depth $depth)
        if ($members.Count -eq 0 -and -not (Resolve-GGGroupName -GroupSid $group.Sid)) { continue }

        $sids = @($members | Select-Object -ExpandProperty 'Sid' -Unique)
        $captured[$group.Sid] = @{
            name    = $group.Name
            action  = $group.Action
            allowed = $sids
        }

        Write-GGOut ('  {0,-28} {1}' -f $group.Name, $sids.Count)
        foreach ($member in $members) {
            Write-GGOut ('      {0,-46} {1}' -f $member.Sid, $member.Name)
        }
    }

    if (-not $NoConfirm) {
        $answer = Read-Host 'write this set as the allowlist? anything unexpected above is a reason to stop (yes/no)'
        if ($answer -ne 'yes') {
            Write-GGOut 'baseline not written'
            return 1
        }
    }

    $document = [ordered]@{
        version   = 1
        host      = $env:COMPUTERNAME
        generated = [datetime]::UtcNow.ToString('o')
        defaults  = @{ action = 'remove'; recurseDepth = $depth }
        groups    = $captured
    }

    $path = Join-Path $script:GGInstallRoot 'baseline.json'
    if (-not $PSCmdlet.ShouldProcess($path, 'write baseline')) { return 1 }

    Set-Content -LiteralPath $path -Value (ConvertTo-Json -InputObject $document -Depth 6) -Encoding UTF8
    $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
    Set-Content -LiteralPath (Join-Path $script:GGInstallRoot 'baseline.sha256') -Value $hash -Encoding UTF8

    Write-GGOut ('baseline written: {0}' -f $path)
    Write-GGOut ('sha256 {0}' -f $hash)
    return 0
}

function Invoke-GGDiscover {
    <#
        Section 9.3 step 3. Produces the candidate list for -ProtectedSids
        without needing to know in advance which account the scoring engine uses.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter()][int]$LookbackHours = 24
    )

    Write-GGOut ('discovery over the last {0} hours' -f $LookbackHours)

    Write-GGOut ''
    Write-GGOut 'SERVICE LOGON IDENTITIES (candidates for -ProtectedSids)'
    foreach ($sid in (Get-GGServiceIdentitySid)) {
        Write-GGOut ('  {0,-46} {1}' -f $sid, (Resolve-GGAccountName -Sid $sid))
    }

    Write-GGOut ''
    Write-GGOut 'ACCOUNTS GRANTED SPECIAL PRIVILEGES (4672)'
    try {
        $after = [datetime]::Now.AddHours(-1 * $LookbackHours)
        $events = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4672; StartTime = $after } -ErrorAction Stop
        $seen = @{}
        foreach ($logEntry in $events) {
            $xml = [xml]$logEntry.ToXml()
            foreach ($node in $xml.Event.EventData.Data) {
                if ([string]$node.Name -eq 'SubjectUserSid') {
                    $sid = [string]$node.'#text'
                    if (-not $seen.ContainsKey($sid)) { $seen[$sid] = 0 }
                    $seen[$sid]++
                }
            }
        }
        foreach ($sid in ($seen.Keys | Sort-Object { $seen[$_] } -Descending)) {
            Write-GGOut ('  {0,-46} {1,-6} {2}' -f $sid, $seen[$sid], (Resolve-GGAccountName -Sid $sid))
        }
    } catch {
        Write-GGOut '  (Security log not readable for 4672)'
    }

    Write-GGOut ''
    Write-GGOut 'NETWORK LOGONS FROM OFF-HOST (4624 type 3)'
    try {
        $after = [datetime]::Now.AddHours(-1 * $LookbackHours)
        $events = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4624; StartTime = $after } -ErrorAction Stop
        $seen = @{}
        foreach ($logEntry in $events) {
            $xml = [xml]$logEntry.ToXml()
            $data = @{}
            foreach ($node in $xml.Event.EventData.Data) { $data[[string]$node.Name] = [string]$node.'#text' }
            if (-not $data.ContainsKey('LogonType') -or $data['LogonType'] -ne '3') { continue }
            if (-not $data.ContainsKey('TargetUserSid')) { continue }
            $address = ''
            if ($data.ContainsKey('IpAddress')) { $address = $data['IpAddress'] }
            if ($address -eq '-' -or $address -eq '127.0.0.1' -or $address -eq '::1') { continue }
            $key = '{0}|{1}' -f $data['TargetUserSid'], $address
            if (-not $seen.ContainsKey($key)) { $seen[$key] = 0 }
            $seen[$key]++
        }
        foreach ($key in ($seen.Keys | Sort-Object { $seen[$_] } -Descending | Select-Object -First 25)) {
            $parts = $key.Split('|')
            Write-GGOut ('  {0,-46} {1,-16} {2}' -f $parts[0], $parts[1], $seen[$key])
        }
    } catch {
        Write-GGOut '  (Security log not readable for 4624)'
    }

    return 0
}

# ---------------------------------------------------------------------------
# Verify, health and report
# ---------------------------------------------------------------------------

function Get-GGAccountFact {
    <#
        What can be learned about a local account without reading the event log.
        On a range that booted twenty minutes ago there is no log history worth
        querying, but the SAM is fully populated from the first second.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param()

    $facts = @{}
    try {
        foreach ($account in (Get-LocalUser -ErrorAction Stop)) {
            $rid = 0
            $parts = $account.SID.Value -split '-'
            if ($parts.Count -gt 0) { [void][int]::TryParse($parts[-1], [ref]$rid) }

            $passwordSet = $null
            try { $passwordSet = $account.PasswordLastSet } catch { $passwordSet = $null }

            $facts[$account.SID.Value] = [pscustomobject]@{
                Name        = [string]$account.Name
                Rid         = $rid
                Enabled     = [bool]$account.Enabled
                PasswordSet = $passwordSet
                Description = [string]$account.Description
            }
        }
    } catch {
        Write-Verbose 'local accounts not enumerable'
    }
    return $facts
}

function Invoke-GGQuickStart {
    <#
        The first-hour path. A competition range is handed over already
        contested: whatever the other side established before you got the box is
        sitting in those groups right now, and a plain -Baseline would capture it
        as legitimate and then defend it for the rest of the event.

        So this does not baseline what it finds. It splits current membership
        into what can be justified from the machine itself and what cannot, shows
        both, and baselines only the first. Everything else is simply absent from
        the allowlist, which means the ordinary engine removes it on the next
        reconcile pass, journaled and reversible like any other removal.

        No new removal path, no heuristic deciding who is hostile.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([int])]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Config,
        [Parameter()][AllowEmptyCollection()][string[]]$Keep = @(),
        [Parameter()][switch]$NoConfirm,
        [Parameter()][switch]$EnforceNow
    )

    $started = [datetime]::UtcNow
    Write-GGOut ('quick start on {0}' -f $env:COMPUTERNAME)
    Write-GGOut ''

    # Instant, and independent of any log history.
    $service = @(Get-GGServiceIdentitySid)
    $facts = Get-GGAccountFact
    $depth = [int](Get-GGConfigValue -Config $Config -Key 'enforcement.recurseDepth' -Fallback 3)

    $wellKnown = @('S-1-5-18', 'S-1-5-19', 'S-1-5-20', 'S-1-5-32-544', 'S-1-5-32-545')
    $keepSet = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($sid in $Keep) { if ($sid) { [void]$keepSet.Add($sid) } }
    foreach ($sid in $service) { [void]$keepSet.Add($sid) }

    $captured = @{}
    $review = New-Object 'System.Collections.Generic.List[psobject]'
    $kept = 0

    foreach ($group in (Get-GGMonitoredGroup)) {
        $members = @(Get-GGGroupMember -GroupSid $group.Sid -Depth $depth)
        if ($members.Count -eq 0 -and -not (Resolve-GGGroupName -GroupSid $group.Sid)) { continue }

        $allowed = New-Object 'System.Collections.Generic.List[string]'
        foreach ($member in $members) {
            $justified = $false
            $reason = ''

            if ($keepSet.Contains($member.Sid)) {
                $justified = $true
                $reason = 'service logon identity'
                if ($Keep -contains $member.Sid) { $reason = 'named on the command line' }
            } elseif ($wellKnown -contains $member.Sid) {
                $justified = $true
                $reason = 'well-known SID'
            } elseif ($member.Sid -match '-500$') {
                $justified = $true
                $reason = 'built-in administrator'
            }

            if ($justified) {
                $allowed.Add($member.Sid)
                $kept++
            } else {
                $fact = $null
                if ($facts.ContainsKey($member.Sid)) { $fact = $facts[$member.Sid] }
                $review.Add([pscustomobject]@{
                    GroupName = $group.Name
                    Sid       = $member.Sid
                    Name      = $member.Name
                    Fact      = $fact
                })
            }
            [void]$reason
        }

        $captured[$group.Sid] = @{
            name    = $group.Name
            action  = $group.Action
            allowed = @($allowed)
        }
    }

    Write-GGOut ('KEEP ({0}) -- justified by what this machine runs as' -f $kept)
    foreach ($sid in @($keepSet)) {
        $label = Resolve-GGAccountName -Sid $sid
        Write-GGOut ('  {0,-46} {1}' -f $sid, $label)
    }

    Write-GGOut ''
    Write-GGOut ('REVIEW ({0}) -- in a monitored group with nothing on this host to justify it' -f $review.Count)
    if ($review.Count -eq 0) {
        Write-GGOut '  (none)'
    } else {
        Write-GGOut ('  {0,-22} {1,-46} {2,-6} {3,-8} {4}' -f 'GROUP', 'SID', 'RID', 'ENABLED', 'PASSWORD SET')
        # Highest RID first: on a freshly built host the newest local account is
        # the last one created, and that is where to look first.
        foreach ($entry in ($review | Sort-Object -Property @{ Expression = { if ($null -ne $_.Fact) { $_.Fact.Rid } else { 0 } } } -Descending)) {
            $rid = ''
            $enabled = ''
            $passwordSet = 'unknown'
            if ($null -ne $entry.Fact) {
                $rid = [string]$entry.Fact.Rid
                $enabled = [string]$entry.Fact.Enabled
                if ($null -ne $entry.Fact.PasswordSet) { $passwordSet = $entry.Fact.PasswordSet.ToString('MM-dd HH:mm') }
            } else {
                $passwordSet = 'not a local account'
            }
            Write-GGOut ('  {0,-22} {1,-46} {2,-6} {3,-8} {4}' -f
                (Get-GGTruncated $entry.GroupName 22), $entry.Sid, $rid, $enabled, $passwordSet)
        }
    }

    Write-GGOut ''
    Write-GGOut 'Everything under REVIEW is left out of the allowlist, so the agent removes it'
    Write-GGOut 'on the next reconcile pass. Every removal is journaled and reversible with -Rollback.'
    Write-GGOut 'Add a SID to KEEP instead with: -QuickStart -KeepSid <sid>'

    if (-not $NoConfirm) {
        Write-GGOut ''
        $answer = Read-Host 'proceed (yes/no)'
        if ($answer -ne 'yes') {
            Write-GGOut 'nothing written'
            return 1
        }
    }

    $document = [ordered]@{
        version   = 1
        host      = $env:COMPUTERNAME
        generated = [datetime]::UtcNow.ToString('o')
        defaults  = @{ action = 'remove'; recurseDepth = $depth }
        groups    = $captured
    }

    $path = Join-Path $script:GGInstallRoot 'baseline.json'
    if (-not $PSCmdlet.ShouldProcess($path, 'write baseline')) { return 1 }

    if (-not (Test-Path -LiteralPath $script:GGInstallRoot)) {
        New-Item -ItemType Directory -Path $script:GGInstallRoot -Force | Out-Null
    }
    Set-Content -LiteralPath $path -Value (ConvertTo-Json -InputObject $document -Depth 6) -Encoding UTF8
    $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
    Set-Content -LiteralPath (Join-Path $script:GGInstallRoot 'baseline.sha256') -Value $hash -Encoding UTF8

    Write-GGOut ''
    Write-GGOut ('baseline written, {0} allowed SID(s)' -f $kept)

    $installed = Invoke-GGInstall -Config $Config -ConfigFile $ConfigPath `
        -TaskPrincipal $RunAsAccount -DryRunRequested:(-not $EnforceNow)

    $elapsed = [int]([datetime]::UtcNow - $started).TotalSeconds
    Write-GGOut ''
    Write-GGOut ('quick start complete in {0}s' -f $elapsed)
    if ($EnforceNow) {
        Write-GGOut ('{0} member(s) will be removed within one reconcile interval' -f $review.Count)
    } else {
        Write-GGOut 'dry run: nothing will be removed. Re-run with -Enforce when you have read the list.'
    }
    Write-GGOut 'next: -Verify, then -Report -Hours 1'
    return $installed
}

function Invoke-GGVerify {
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Config
    )

    $failure = 0

    foreach ($name in $script:GGTaskName) {
        try {
            $task = Get-ScheduledTask -TaskName $name -ErrorAction Stop
            if ($task.State -eq 'Disabled') {
                Write-GGOut ('FAIL  task {0} is disabled' -f $name)
                $failure++
            } else {
                Write-GGOut ('ok    task {0} {1}' -f $name, $task.State)
            }
        } catch {
            Write-GGOut ('FAIL  task {0} is missing' -f $name)
            $failure++
        }
    }

    if (Test-GGAuditPolicy) {
        Write-GGOut 'ok    audit subcategory Security Group Management'
    } else {
        Write-GGOut 'FAIL  audit subcategory Security Group Management is not enabled'
        $failure++
    }

    $chain = Test-GGJournalChain
    if ($chain.Intact) {
        Write-GGOut ('ok    rollback journal intact, {0} record(s)' -f $chain.Count)
    } else {
        Write-GGOut ('FAIL  rollback journal chain broken at id {0}' -f $chain.BrokenAt)
        $failure++
    }

    $baselinePath = Join-Path $script:GGInstallRoot 'baseline.json'
    if (Test-Path -LiteralPath $baselinePath) {
        $baseline = Import-GGBaseline -FilePath $baselinePath
        $count = 0
        if ($baseline.ContainsKey('groups')) { $count = $baseline['groups'].Count }
        Write-GGOut ('ok    allowlist readable, {0} groups' -f $count)

        $hashPath = Join-Path $script:GGInstallRoot 'baseline.sha256'
        if (Test-Path -LiteralPath $hashPath) {
            $expected = (Get-Content -LiteralPath $hashPath -Raw).Trim()
            $actual = (Get-FileHash -LiteralPath $baselinePath -Algorithm SHA256).Hash
            if ($expected -ne $actual) {
                Write-GGOut 'FAIL  baseline hash mismatch, changed outside a -Baseline run'
                $failure++
            } else {
                Write-GGOut 'ok    baseline hash matches'
            }
        }
    } else {
        Write-GGOut 'FAIL  no baseline, the allowlist would resolve empty'
        $failure++
    }

    try {
        $acl = Get-Acl -LiteralPath $script:GGInstallRoot
        if ($acl.AreAccessRulesProtected) {
            Write-GGOut 'ok    install directory ACL is explicit'
        } else {
            Write-GGOut 'FAIL  install directory still inherits permissions'
            $failure++
        }
    } catch {
        Write-GGOut 'FAIL  install directory ACL not readable'
        $failure++
    }

    $logPath = [string](Get-GGConfigValue -Config $Config -Key 'sinks.file.path' -Fallback 'C:\ProgramData\gg\gg.log')
    if (Test-Path -LiteralPath $logPath) {
        $age = ([datetime]::Now - (Get-Item -LiteralPath $logPath).LastWriteTime).TotalMinutes
        Write-GGOut ('ok    last log write {0:0} minutes ago' -f $age)
    } else {
        Write-GGOut 'FAIL  no log file, the agent has never run'
        $failure++
    }

    # The service, but only when this host was told to run one. Checking the
    # SCM state is not enough: the loop runs in a child of the process the SCM
    # launched, so a live agent with a Stopped service is normal and a Running
    # service with no loop is not. What is verified is that something is
    # actually reconciling.
    if (Test-Path -LiteralPath (Join-Path $script:GGInstallRoot 'service.enabled')) {
        $service = Get-Service -Name 'GroupGuardSvc' -ErrorAction SilentlyContinue
        if ($null -eq $service) {
            Write-GGOut 'FAIL  service.enabled is set but GroupGuardSvc does not exist'
            $failure++
        } else {
            $loops = @(Get-GGServiceLoopProcess).Count
            if ($loops -eq 0) {
                Write-GGOut ('FAIL  GroupGuardSvc is {0} and no service loop is running; start it with sc.exe start GroupGuardSvc' -f $service.Status)
                $failure++
            } else {
                Write-GGOut ('ok    service loop running, {0} process(es)' -f $loops)
            }

            try {
                $identity = (Get-CimInstance -ClassName Win32_Service -Filter "Name='GroupGuardSvc'" -ErrorAction Stop).StartName
                if ($identity -match 'LocalSystem') {
                    Write-GGOut 'FAIL  the service runs as LocalSystem, which this design does not allow'
                    $failure++
                } else {
                    Write-GGOut ('ok    service identity {0}' -f $identity)
                }
            } catch {
                Write-GGOut 'FAIL  service identity not readable'
                $failure++
            }
        }
    }

    # Layer 1, when a policy exists at all.
    if (Test-Path -LiteralPath (Join-Path $script:GGInstallRoot 'restricted.inf')) {
        if (Test-GGPolicyIntegrity) {
            Write-GGOut 'ok    Layer 1 policy matches both recorded hashes'
        } else {
            Write-GGOut 'FAIL  Layer 1 policy does not match its recorded hash, it was edited outside -ExportPolicy'
            $failure++
        }
    }

    if ($failure -gt 0) {
        Write-GGOut ('{0} check(s) failed' -f $failure)
        return 1
    }
    Write-GGOut 'all checks passed'
    return 0
}

function Invoke-GGHealthCheck {
    <#
        The single-host form. It needs no ingest and no console, which is what
        makes it usable during Tier 1 before any console exists.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Config
    )

    $components = Get-GGComponentState
    $runtime = Get-GGRuntimeState

    Write-GGOut ('HOST {0}   profile {1}   mode {2}   version {3}' -f
        $env:COMPUTERNAME,
        (Get-GGConfigValue -Config $Config -Key 'profile' -Fallback 'staffed'),
        (Get-GGConfigValue -Config $Config -Key 'enforcement.mode' -Fallback 'dryrun'),
        $script:GGVersion)
    Write-GGOut ''

    $degraded = 0
    foreach ($key in ($components.Keys | Sort-Object)) {
        $value = [string]$components[$key]
        $mark = 'ok  '
        if (@('running', 'ok') -notcontains $value) { $mark = 'DEG '; $degraded++ }
        Write-GGOut ('{0} {1,-16} {2}' -f $mark, $key, $value)
    }

    Write-GGOut ''
    Write-GGOut ('heartbeat sequence {0}' -f $runtime['Sequence'])
    Write-GGOut ('removals in the last 15 minutes: {0}' -f @($runtime['Removal']).Count)

    if ($degraded -gt 0) { return 1 }
    return 0
}

function Invoke-GGReport {
    <#
        Section 11. Designed for someone reading it with fifteen minutes and a
        coffee: what was attempted, what the tool did, and what it could not fix.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Config,
        [Parameter()][int]$LookbackHours = 24
    )

    $path = [string](Get-GGConfigValue -Config $Config -Key 'sinks.file.path' -Fallback 'C:\ProgramData\gg\gg.log')
    if (-not (Test-Path -LiteralPath $path)) {
        Write-GGOut 'no log file'
        return 1
    }

    $after = [datetime]::UtcNow.AddHours(-1 * $LookbackHours)
    $records = New-Object 'System.Collections.Generic.List[psobject]'
    foreach ($line in (Get-Content -LiteralPath $path)) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        try {
            $record = ConvertFrom-Json -InputObject $line -ErrorAction Stop
        } catch {
            continue
        }
        if ((Get-GGPropertyName -InputObject $record) -notcontains 'ts') { continue }
        if (([datetime]$record.ts).ToUniversalTime() -lt $after) { continue }
        $records.Add($record)
    }

    $counted = @{}
    foreach ($record in $records) {
        $id = [string]$record.eventId
        if (-not $counted.ContainsKey($id)) { $counted[$id] = 0 }
        $counted[$id]++
    }

    Write-GGOut ('GroupGuard report   {0}   last {1}h   {2} records' -f $env:COMPUTERNAME, $LookbackHours, $records.Count)
    Write-GGOut ''
    foreach ($id in ($counted.Keys | Sort-Object)) {
        Write-GGOut ('  {0}  {1}' -f $id, $counted[$id])
    }

    $unresolved = @($records | Where-Object { @(9003, 9012, 9017) -contains [int]$_.eventId })
    Write-GGOut ''
    Write-GGOut ('UNRESOLVED ({0}) -- these are what may still be live on this host' -f $unresolved.Count)
    foreach ($record in $unresolved) {
        $group = ''
        if ((Get-GGPropertyName -InputObject $record) -contains 'groupName') { $group = [string]$record.groupName }
        $member = ''
        if ((Get-GGPropertyName -InputObject $record) -contains 'memberSid') { $member = [string]$record.memberSid }
        $result = ''
        if ((Get-GGPropertyName -InputObject $record) -contains 'result') { $result = [string]$record.result }
        Write-GGOut ('  {0}  {1,-5} {2,-22} {3,-46} {4}' -f
            ([datetime]$record.ts).ToLocalTime().ToString('MM-dd HH:mm:ss'), $record.eventId, $group, $member, $result)
    }

    if ($unresolved.Count -gt 0) { return 1 }
    return 0
}

# ---------------------------------------------------------------------------
# Configuration verbs
# ---------------------------------------------------------------------------

function Show-GGCompat {
    <#
        One screen per machine. Run it on each image the range gives you before
        deciding what to deploy where.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param()

    $machine = Get-GGEnvironmentProfile

    Write-GGOut ('{0}' -f $machine.OsName)
    Write-GGOut ('version {0}   role {1}   locale {2}' -f $machine.OsVersion, $machine.Role, $machine.Locale)
    Write-GGOut ('PowerShell {0} {1}   graphics stack {2}' -f
        $machine.PsVersion, $machine.PsEdition, $(if ($machine.HasGui) { 'present' } else { 'absent (Server Core)' }))
    if ($machine.DomainSid) {
        Write-GGOut ('domain SID {0} -- the domain groups are monitored on this host' -f $machine.DomainSid)
    } else {
        Write-GGOut 'no domain SID -- only the ten local groups are monitored, by design'
    }

    Write-GGOut ''
    Write-GGOut 'CAPABILITY                    PRESENT  FALLBACK'
    $blocking = 0
    foreach ($entry in $machine.Capability) {
        $mark = 'yes'
        $note = ''
        if (-not $entry.Present) {
            $mark = 'NO'
            $note = $entry.Fallback
            if ($entry.Fallback -like 'none*') { $blocking++ }
        }
        Write-GGOut ('{0,-29} {1,-8} {2}' -f (Get-GGTruncated $entry.Name 29), $mark, $note)
    }

    Write-GGOut ''
    if ($blocking -gt 0) {
        Write-GGOut ('{0} capability gap(s) with no fallback. The agent will not work here as built.' -f $blocking)
        return 1
    }
    Write-GGOut 'every gap has a fallback; the agent works on this host'

    if (-not $machine.HasGui) {
        Write-GGOut 'GroupGuard-Gui.ps1 cannot run here. Use GroupGuard-Console.ps1 from another machine.'
    }
    return 0
}

function Show-GGPrivilege {
    <#
        Answers two questions in one screen: can this account do the job, and is
        it carrying anything it does not need.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory = $true)][ValidateSet('Agent', 'Collector', 'Console')][string]$Role
    )

    $report = Test-GGPrivilege -Role $Role
    Write-GGOut ('role {0}' -f $report.Role)
    Write-GGOut ('running as {0}' -f $report.Identity)
    Write-GGOut ('sid {0}' -f $report.Sid)
    Write-GGOut ''
    Write-GGOut 'REQUIRED'
    foreach ($line in $report.Required) { Write-GGOut ('  {0}' -f $line) }

    if ($report.Missing.Count -gt 0) {
        Write-GGOut ''
        Write-GGOut 'MISSING -- the component cannot do its job without these'
        foreach ($line in $report.Missing) { Write-GGOut ('  {0}' -f $line) }
    }

    if ($report.Excess.Count -gt 0) {
        Write-GGOut ''
        Write-GGOut 'EXCESS -- held but not needed, and lost to whoever takes this host'
        foreach ($line in $report.Excess) { Write-GGOut ('  {0}' -f $line) }
    }

    Write-GGOut ''
    if ($report.Missing.Count -eq 0 -and $report.Excess.Count -eq 0) {
        Write-GGOut 'account matches the role exactly'
        return 0
    }
    if ($report.Missing.Count -gt 0) { return 1 }
    return 2
}

function Invoke-GGRollbackVerb {
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter()][AllowNull()][object]$SinceTime = $null,
        [Parameter()][int]$JournalId = 0,
        [Parameter()][switch]$Everything
    )

    $chain = Test-GGJournalChain
    if (-not $chain.Intact) {
        Write-GGOut ('rollback journal chain BROKEN at id {0}. Someone edited or truncated it.' -f $chain.BrokenAt)
        Write-GGOut 'Refusing to replay a tampered journal. Inspect it by hand.'
        return 1
    }
    if ($chain.Count -eq 0) {
        Write-GGOut 'rollback journal is empty; nothing to undo'
        return 0
    }

    $result = Invoke-GGRollback -Since $SinceTime -Id $JournalId -All:$Everything -Confirm:$false
    foreach ($row in $result.Records) {
        Write-GGOut ('  id {0,-5} {1,-46} {2,-22} {3}' -f $row.Id, $row.MemberSid, $row.Group, $row.Result)
    }
    Write-GGOut ''
    Write-GGOut ('restored {0}, failed {1}, journal intact over {2} record(s)' -f $result.Restored, $result.Failed, $chain.Count)
    if ($result.Failed -gt 0) { return 1 }
    return 0
}

function Resolve-GGPrincipalToSid {
    <#
        Accepts either a SID or an account name and returns a SID. A name is
        resolved through NTAccount, which handles both users and groups and both
        local and domain principals. Returns empty when nothing resolves, so a
        typo cannot silently allowlist the wrong thing.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)][string]$Principal
    )

    if ($Principal -match '^S-1-[0-9-]+$') {
        try {
            [void](New-Object System.Security.Principal.SecurityIdentifier($Principal))
            return $Principal
        } catch {
            return ''
        }
    }

    try {
        return (New-Object System.Security.Principal.NTAccount($Principal)).Translate(
            [System.Security.Principal.SecurityIdentifier]).Value
    } catch {
        return ''
    }
}

function Edit-GGAllowlist {
    <#
        Adds or removes a valid principal in the baseline allowlist for a group.
        This is how a legitimate user or group is declared, so it is validated
        hard: the group SID must be one this host monitors, and the principal
        must resolve to a real SID. The baseline is then rehashed, exactly as a
        -Baseline run would, so the watchdog does not flag the change as tampering.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([int])]
    param(
        [Parameter(Mandatory = $true)][ValidateSet('add', 'remove')][string]$Operation,
        [Parameter(Mandatory = $true)][string]$GroupSid,
        [Parameter(Mandatory = $true)][string]$Principal,
        [Parameter(Mandatory = $true)][string]$BaselineFile
    )

    $monitored = @(Get-GGMonitoredGroup | Select-Object -ExpandProperty 'Sid')
    if ($monitored -notcontains $GroupSid) {
        Write-GGOut ('{0} is not a monitored group on this host' -f $GroupSid)
        return 1
    }

    $sid = Resolve-GGPrincipalToSid -Principal $Principal
    if (-not $sid) {
        Write-GGOut ('could not resolve to a SID: {0}' -f $Principal)
        return 1
    }

    if (-not (Test-Path -LiteralPath $BaselineFile)) {
        Write-GGOut 'no baseline yet; run -Baseline or -QuickStart first'
        return 1
    }

    $baseline = Import-GGBaseline -FilePath $BaselineFile
    if (-not $baseline['groups'].ContainsKey($GroupSid)) {
        $baseline['groups'][$GroupSid] = @{ name = (Resolve-GGGroupName -GroupSid $GroupSid); action = 'remove'; allowed = @() }
    }

    $allowed = New-Object 'System.Collections.Generic.List[string]'
    foreach ($existing in $baseline['groups'][$GroupSid]['allowed']) {
        if ([string]$existing -ne $sid) { $allowed.Add([string]$existing) }
    }
    if ($Operation -eq 'add') {
        if ($allowed -contains $sid) {
            Write-GGOut ('{0} is already allowed in {1}' -f $sid, $GroupSid)
            return 0
        }
        $allowed.Add($sid)
    }

    if (-not $PSCmdlet.ShouldProcess(('{0} in {1}' -f $sid, $GroupSid), ('allowlist {0}' -f $Operation))) { return 1 }

    # Rebuild the whole document so every group is preserved, then rehash.
    $groups = [ordered]@{}
    foreach ($groupSidKey in $baseline['groups'].Keys) {
        $entry = $baseline['groups'][$groupSidKey]
        $list = $entry['allowed']
        if ($groupSidKey -eq $GroupSid) { $list = @($allowed) }
        $groups[$groupSidKey] = @{ name = $entry['name']; action = $entry['action']; allowed = @($list) }
    }
    $document = [ordered]@{
        version   = 1
        host      = $env:COMPUTERNAME
        generated = [datetime]::UtcNow.ToString('o')
        defaults  = @{ action = 'remove'; recurseDepth = 3 }
        groups    = $groups
    }

    Set-Content -LiteralPath $BaselineFile -Value (ConvertTo-Json -InputObject $document -Depth 6) -Encoding UTF8
    $hash = (Get-FileHash -LiteralPath $BaselineFile -Algorithm SHA256).Hash
    Set-Content -LiteralPath (Join-Path $script:GGInstallRoot 'baseline.sha256') -Value $hash -Encoding UTF8

    $name = Resolve-GGAccountName -Sid $sid
    Write-GGOut ('{0} {1} ({2}) {3} group {4}' -f $Operation, $sid, $name,
        $(if ($Operation -eq 'add') { 'in' } else { 'from' }), $GroupSid)
    Write-GGOut 'baseline rehashed; the change takes effect on the next reconcile pass'
    return 0
}

function Invoke-GGShowConfig {
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Config
    )

    $source = Get-GGConfigSourceTable
    Write-GGOut 'KEY                                            SOURCE          VALUE'
    foreach ($key in ($Config.Keys | Sort-Object)) {
        $origin = 'default'
        if ($source.ContainsKey($key)) { $origin = [string]$source[$key] }
        $value = $Config[$key]
        if ($value -is [array]) { $value = ($value -join ',') }
        Write-GGOut ('{0,-46} {1,-15} {2}' -f $key, $origin, $value)
    }
    return 0
}

function Set-GGConfigBranch {
    <#
        Writes one value at a dotted path, rebuilding each level it passes
        through so the siblings at that level survive. A branch that is not an
        object -- a section a previous version flattened into a scalar -- is
        replaced by a fresh one rather than merged with, which repairs the file
        on the next write.
    #>
    [CmdletBinding()]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Mutates an in-memory dictionary. The caller prompts once, before the file is written.')]
    param(
        [Parameter(Mandatory = $true)][System.Collections.Specialized.OrderedDictionary]$Document,
        [Parameter(Mandatory = $true)][string[]]$Segment,
        [Parameter(Mandatory = $true)][AllowNull()][object]$Value
    )

    if ($Segment.Count -eq 1) {
        $Document[$Segment[0]] = $Value
        return
    }

    $head = $Segment[0]
    $branch = [ordered]@{}
    if ($Document.Contains($head)) {
        $existing = $Document[$head]
        if ($existing -is [System.Collections.IDictionary]) {
            foreach ($name in $existing.Keys) { $branch[$name] = $existing[$name] }
        } elseif ($existing -is [psobject] -and $existing -isnot [string] -and $existing -isnot [ValueType]) {
            foreach ($property in $existing.PSObject.Properties) { $branch[$property.Name] = $property.Value }
        }
    }

    Set-GGConfigBranch -Document $branch -Segment $Segment[1..($Segment.Count - 1)] -Value $Value
    $Document[$head] = $branch
}

function Invoke-GGSetConfig {
    <#
        Dotted paths, one value at a time, validated before it is written. No
        text editor on a server that is under attack.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([int])]
    param(
        [Parameter(Mandatory = $true)][string]$Assignment,
        [Parameter(Mandatory = $true)][string]$FilePath
    )

    if ($Assignment -notmatch '^[A-Za-z0-9_.]+=[^=]*$') {
        Write-GGOut 'expected key=value with a dotted key'
        return 1
    }

    $pair = $Assignment.Split('=', 2)
    $key = $pair[0]
    $raw = $pair[1]

    $defaults = Get-GGDefaultConfig
    if (-not $defaults.ContainsKey($key)) {
        Write-GGOut ('unknown key: {0}' -f $key)
        return 1
    }

    $current = $defaults[$key]
    $value = $raw
    if ($current -is [int]) {
        $parsed = 0
        if (-not [int]::TryParse($raw, [ref]$parsed)) {
            Write-GGOut ('{0} takes an integer' -f $key)
            return 1
        }
        $value = $parsed
    } elseif ($current -is [bool]) {
        if (@('true', 'false') -notcontains $raw.ToLowerInvariant()) {
            Write-GGOut ('{0} takes true or false' -f $key)
            return 1
        }
        $value = ($raw.ToLowerInvariant() -eq 'true')
    }

    $document = [ordered]@{}
    if (Test-Path -LiteralPath $FilePath) {
        try {
            $existing = ConvertFrom-Json -InputObject (Get-Content -LiteralPath $FilePath -Raw) -ErrorAction Stop
            foreach ($property in $existing.PSObject.Properties) { $document[$property.Name] = $property.Value }
        } catch {
            Write-GGOut 'existing config is not valid JSON, refusing to overwrite it blindly'
            return 1
        }
    }

    # Rebuilt as a nested document so the file stays in the section 12.1 shape.
    # Every segment is walked, not just the first two: sinks.syslog.enabled used
    # to write the value at sinks.syslog and take server, port, protocol and
    # validateCertificate with it, leaving a config that still parsed.
    Set-GGConfigBranch -Document $document -Segment $key.Split('.') -Value $value

    if (-not $PSCmdlet.ShouldProcess($FilePath, ('set {0}' -f $key))) { return 1 }

    $parent = Split-Path -Parent $FilePath
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    Set-Content -LiteralPath $FilePath -Value (ConvertTo-Json -InputObject $document -Depth 6) -Encoding UTF8

    $hash = (Get-FileHash -LiteralPath $FilePath -Algorithm SHA256).Hash
    Set-Content -LiteralPath (Join-Path $script:GGInstallRoot 'config.sha256') -Value $hash -Encoding UTF8

    Write-GGOut ('{0} = {1}' -f $key, $value)
    return 0
}

function Test-GGIntegral {
    <#
        ConvertFrom-Json widens numbers to Int64 on some hosts and keeps Int32
        on others, so a type check against [int] alone rejects a valid file.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter()][AllowNull()][object]$Value
    )

    if ($null -eq $Value) { return $false }
    return (@([byte], [int16], [uint16], [int], [uint32], [long], [uint64]) -contains $Value.GetType())
}

function Invoke-GGTestConfig {
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory = $true)][string]$FilePath
    )

    if (-not (Test-Path -LiteralPath $FilePath)) {
        Write-GGOut 'no config file, the tool would run on compiled defaults'
        return 0
    }

    try {
        $parsed = ConvertFrom-Json -InputObject (Get-Content -LiteralPath $FilePath -Raw) -ErrorAction Stop
    } catch {
        Write-GGOut ('invalid JSON: {0}' -f $_.Exception.Message)
        return 1
    }

    $defaults = Get-GGDefaultConfig
    $flat = ConvertTo-GGFlatConfig -Node $parsed
    $bad = 0

    foreach ($key in $flat.Keys) {
        if (-not $defaults.ContainsKey($key)) {
            Write-GGOut ('unknown key: {0}' -f $key)
            $bad++
            continue
        }
        $expected = $defaults[$key]
        $actual = $flat[$key]
        if ($expected -is [int] -and -not (Test-GGIntegral -Value $actual)) {
            Write-GGOut ('{0} should be an integer' -f $key)
            $bad++
        }
        if ($expected -is [bool] -and -not ($actual -is [bool])) {
            Write-GGOut ('{0} should be true or false' -f $key)
            $bad++
        }
    }

    if ($bad -gt 0) {
        Write-GGOut ('{0} problem(s)' -f $bad)
        return 1
    }
    Write-GGOut 'config valid'
    return 0
}

# ---------------------------------------------------------------------------
# Run modes
# ---------------------------------------------------------------------------

function Invoke-GGTriggerMode {
    <#
        The fast path. Reads the events that fired the task and acts on the
        groups they name, then hands off to a normal sweep of those groups so
        the decision is still made from live membership rather than from the
        event, which may describe a state that has already changed.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Config,
        [Parameter(Mandatory = $true)][hashtable]$BaselineData,
        [Parameter()][AllowEmptyCollection()][string[]]$InlineSid = @(),
        [Parameter()][switch]$DryRunRequested
    )

    $events = @(Read-GGGroupEvent -WithinSeconds 120)
    if ($events.Count -eq 0) { return 0 }

    $selfSid = @(Get-GGSelfSid)
    foreach ($observed in $events) {
        # A removal performed by the tool itself emits 4733 and the additions it
        # reacts to are its own. Resolved from the running identity rather than
        # assumed to be SYSTEM, so the agent still recognises its own actions
        # when it runs under a dedicated service account.
        if ($selfSid -contains $observed.SubjectSid) { continue }

        Write-GGLog -Config $Config -Record (New-GGRecord -EventId 9001 -Tier 'handled' -Severity 'medium' -Field @{
            groupSid      = $observed.GroupSid
            groupName     = $observed.GroupName
            memberSid     = $observed.MemberSid
            subjectSid    = $observed.SubjectSid
            subjectName   = $observed.SubjectName
            subjectLogonId = $observed.SubjectLogonId
            sourceEventId = $observed.EventId
            result        = 'addition observed'
        })
    }

    $result = Invoke-GGReconcile -Config $Config -Baseline $BaselineData `
        -InlineSid $InlineSid -Enforce:(Test-GGEnforcing -Config $Config -DryRunRequested:$DryRunRequested) -Confirm:$false
    Write-Verbose ('trigger sweep: detected {0}, removed {1}, failed {2}' -f
        $result.Detected, $result.Removed, $result.Failed)
    return 0
}

function Invoke-GGReconcileMode {
    <#
        The task can only fire once a minute (see ConvertTo-GGTaskInterval). To
        keep the section 6.4 worst-case exposure, when the configured cadence is
        sub-minute this loops within the minute, spaced by that cadence, and
        stops before the next launch so the two never overlap. The named mutex in
        the entry point is the backstop if they ever do.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Config,
        [Parameter(Mandatory = $true)][hashtable]$BaselineData,
        [Parameter()][AllowEmptyCollection()][string[]]$InlineSid = @(),
        [Parameter()][switch]$DryRunRequested
    )

    $enforcing = Test-GGEnforcing -Config $Config -DryRunRequested:$DryRunRequested
    $cadence = [int](Get-GGConfigValue -Config $Config -Key 'intervals.reconcileSeconds' -Fallback 20)

    # One pass always runs; further passes run only while a full cadence still
    # fits before the minute is out.
    $deadline = [datetime]::UtcNow.AddSeconds(58)
    $result = $null
    $passes = 0
    do {
        $result = Invoke-GGReconcile -Config $Config -Baseline $BaselineData `
            -InlineSid $InlineSid -Enforce:$enforcing -Confirm:$false
        $passes++
        if ($cadence -ge 60 -or [datetime]::UtcNow.AddSeconds($cadence) -ge $deadline) { break }
        Start-Sleep -Seconds $cadence
    } while ($true)
    Write-Verbose ('reconcile ran {0} pass(es) at {1}s cadence' -f $passes, $cadence)

    $status = 'ok'
    if (-not $enforcing) { $status = 'dry' }
    if ($result.Failed -gt 0 -or $result.Reentry -ne 'ok') { $status = 'deg' }

    $zone = [string](Get-GGConfigValue -Config $Config -Key 'sinks.dns.zone' -Fallback '')
    if ($zone) {
        [void](Send-GGHeartbeat -Zone $zone -Status $status -Sequence $result.Sequence)
    }

    Write-GGHealthRecord -Config $Config -Sequence $result.Sequence -ReentryState $result.Reentry
    return 0
}

function Invoke-GGWatchdogMode {
    <#
        Section 6.6. Every response here is automatic and none of them waits for
        input, because during the unattended window there is nobody to wait for.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([int])]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Config,
        [Parameter(Mandatory = $true)][string]$WatchdogConfigFile,
        [Parameter()][string]$TaskPrincipal = 'S-1-5-18',
        [Parameter()][switch]$DryRunRequested
    )

    $healed = 0

    foreach ($name in $script:GGTaskName) {
        $present = $false
        try {
            $task = Get-ScheduledTask -TaskName $name -ErrorAction Stop
            $present = $true
            if ($task.State -eq 'Disabled') {
                Enable-ScheduledTask -TaskName $name -ErrorAction Stop | Out-Null
                $healed++
                Write-GGLog -Config $Config -Record (New-GGRecord -EventId 9010 -Tier 'action' -Severity 'high' -Field @{
                    action = 'enable-task'
                    result = ('re-enabled {0}' -f $name)
                })
            }
        } catch {
            $present = $false
        }

        if (-not $present) {
            $healed++
            [void](Install-GGTask -Config $Config -ConfigFile $WatchdogConfigFile -TaskPrincipal $TaskPrincipal -DryRunRequested:$DryRunRequested)
            Write-GGLog -Config $Config -Record (New-GGRecord -EventId 9010 -Tier 'action' -Severity 'high' -Field @{
                action = 'recreate-task'
                result = ('recreated {0}' -f $name)
            })
        }
    }

    if (-not (Test-GGAuditPolicy)) {
        $healed++
        Install-GGAuditPolicy
        Write-GGLog -Config $Config -Record (New-GGRecord -EventId 9005 -Tier 'action' -Severity 'high' -Field @{
            action = 're-arm-audit'
            result = 'Security Group Management auditing was disabled and has been re-enabled'
        })
    }

    # A cleared Security log removes the evidence, not the change, and the
    # reconcile loop does not depend on the log. Record it and carry on.
    try {
        $cleared = @(Get-WinEvent -FilterHashtable @{
            LogName = 'Security'; Id = 1102; StartTime = [datetime]::Now.AddMinutes(-5)
        } -ErrorAction Stop)
        if ($cleared.Count -gt 0) {
            Write-GGLog -Config $Config -Record (New-GGRecord -EventId 9005 -Tier 'action' -Severity 'high' -Field @{
                action = 'log-cleared'
                result = 'Security log was cleared; reconciliation is unaffected'
            })
        }
    } catch {
        Write-Verbose 'could not query 1102'
    }

    # Mutual supervision (section 6.6). The tasks and the service each recreate
    # the other, so killing one restores it from the other and neither is
    # authoritative. The watchdog task rebuilds the service; the service rebuilds
    # the tasks. Only attempt it where the service was meant to exist.
    if (Test-GGServiceExpected) {
        if (-not (Test-GGServiceHealthy)) {
            $healed++
            $dedicated = ((Get-Content -LiteralPath (Join-Path $script:GGInstallRoot 'service.enabled') -ErrorAction SilentlyContinue) -join '') -match 'account'
            [void](Install-GGService -EnforceMode:(Test-GGEnforcing -Config $Config -DryRunRequested:$DryRunRequested) -DedicatedAccount:$dedicated)
            Write-GGLog -Config $Config -Record (New-GGRecord -EventId 9010 -Tier 'action' -Severity 'high' -Field @{
                action = 'recreate-service'
                result = 'GroupGuardSvc was missing or stopped and has been restored'
            })
        }
    }

    $runtime = Get-GGRuntimeState
    Write-GGHealthRecord -Config $Config -Sequence ([int]$runtime['Sequence']) -SelfHealCount $healed
    return 0
}

function Test-GGServiceExpected {
    <#
        The service is present only where it was deliberately installed. Its
        marker file lets the watchdog know whether a missing service is a fault
        to heal or simply a Tier 1 install that never had one.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    return (Test-Path -LiteralPath (Join-Path $script:GGInstallRoot 'service.enabled'))
}

function Test-GGServiceHealthy {
    <#
        Healthy means a registered service AND a live enforcement loop, which
        are two different questions here.

        The service control manager's status is not evidence on its own. The
        handshake is completed by a process the SCM did not launch, which is why
        sc stop answers 1061, and the status it reports can stay RUNNING while
        the loop that does the actual work is gone. -Verify was already changed
        to stop trusting it; the watchdog is the component that repairs the
        service, so it is the one that most needs the reliable check.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    if ((Invoke-GGNative -FilePath 'sc.exe' -ArgumentList @('query', 'GroupGuardSvc')) -ne 0) {
        return $false
    }
    return (@(Get-GGServiceLoopProcess).Count -gt 0)
}

function New-GGServicePassword {
    <#
        A long password from a cryptographic source, built straight into a
        SecureString. The plaintext is never materialized here: New-LocalUser
        takes the SecureString directly, and sc.exe gets the plaintext only
        through a marshalled copy that is zeroed immediately after use. Windows
        then holds the password as an LSA secret, so no copy of ours survives.
    #>
    [CmdletBinding()]
    [OutputType([System.Security.SecureString])]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Generates a value in memory. It changes nothing until the caller installs the service.')]
    param()

    $bytes = New-Object byte[] 30
    $generator = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $generator.GetBytes($bytes)
    } finally {
        $generator.Dispose()
    }
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789@#%+=-_'

    $secure = New-Object System.Security.SecureString
    foreach ($b in $bytes) { $secure.AppendChar($alphabet[$b % $alphabet.Length]) }
    # One of each class so the password always meets complexity policy.
    foreach ($c in @('A', 'a', '1', '@')) { $secure.AppendChar([char]$c) }
    $secure.MakeReadOnly()
    return $secure
}

function Invoke-GGWithPlaintext {
    <#
        Runs a script block with the plaintext of a SecureString, then zeroes the
        unmanaged buffer. Confines the plaintext lifetime to the single sc.exe
        call that genuinely needs it.
    #>
    [CmdletBinding()]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', '',
        Justification = 'The whole point is to bound the plaintext lifetime; it is marshalled from a SecureString and zeroed in finally.')]
    param(
        [Parameter(Mandatory = $true)][System.Security.SecureString]$Secure,
        [Parameter(Mandatory = $true)][scriptblock]$Action
    )

    $bstr = [IntPtr]::Zero
    try {
        $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($Secure)
        $plain = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
        & $Action $plain
    } finally {
        if ($bstr -ne [IntPtr]::Zero) {
            [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        }
    }
}

function Install-GGService {
    <#
        Section 6.6. A second execution path that does not depend on the Task
        Scheduler service: stopping Schedule kills all four tasks in one action,
        so an independent service is what survives it.

        Identity, deliberately not LocalSystem. Running a service as SYSTEM hands
        SYSTEM to anyone who can influence what it runs, which is the escalation
        this whole design exists to deny. Two supported identities, both least
        privilege for what the agent actually needs (local Administrators, to
        manage group membership -- there is no finer Windows right for that):

          Virtual  (default): NT SERVICE\GroupGuardSvc. Machine-managed, no
                   password to steal or replay, cannot be used for interactive
                   or network logon, and bound to this host. Added to local
                   Administrators for the group-management right and nothing more.
          Account  (-ServicePassword): a dedicated local account with a 30-plus
                   character random password generated here and discarded after
                   Windows stores it as an LSA secret. Interactive and network
                   logon are denied; only "log on as a service" is granted.

        A PowerShell loop is not a true Windows service, so the SCM start times
        out and the failure actions restart it; mutual supervision recreates it
        if deleted. That combination keeps it alive, not a clean SCM handshake.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([bool])]
    param(
        [Parameter()][switch]$EnforceMode,
        [Parameter()][switch]$DedicatedAccount
    )

    if (-not $PSCmdlet.ShouldProcess('GroupGuardSvc', 'install service')) { return $false }

    $script = Join-Path $script:GGInstallRoot 'GroupGuard.ps1'
    $enforce = ''
    if ($EnforceMode) { $enforce = ' -Enforce' }

    # cmd.exe is in front of powershell.exe on purpose, and it is not
    # decoration. Measured on Windows 11 26100: a service whose binary is
    # powershell.exe directly is never started at all -- no process, no output,
    # the SCM simply times the start out -- while the same command line behind
    # cmd.exe /c starts, runs as the service account, and completes the SCM
    # handshake from Connect-GGServiceControl, so the service reaches RUNNING.
    $binPath = ('cmd.exe /c powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -Mode Service -InstallRoot "{1}" -ConfigPath "{2}"{3}' -f
        $script, $script:GGInstallRoot, $ConfigPath, $enforce)

    # Localized: the local Administrators group is "Administrateurs" on a French
    # host, so resolve it from its SID before any net localgroup call.
    $adminGroup = Resolve-GGGroupName -GroupSid 'S-1-5-32-544'

    try {
        $marker = 'virtual'
        if ($DedicatedAccount) { $marker = 'account' }
        Set-Content -LiteralPath (Join-Path $script:GGInstallRoot 'service.enabled') -Value $marker -Encoding ASCII

        # sc.exe query, not Get-Service: a ServiceController is left holding an
        # open handle to the service until the garbage collector finalizes it,
        # and a service with an open handle is only marked for deletion, so the
        # sc create below would fail 1072 depending on GC timing.
        if ((Invoke-GGNative -FilePath 'sc.exe' -ArgumentList @('query', 'GroupGuardSvc')) -eq 0) {
            [void](Stop-GGServiceProcess -TimeoutSeconds 15 -Confirm:$false)
            [void](Invoke-GGNative -FilePath 'sc.exe' -ArgumentList @('delete', 'GroupGuardSvc'))
            # Wait for the deletion to actually take rather than assuming it.
            for ($waited = 0; $waited -lt 15; $waited++) {
                if ((Invoke-GGNative -FilePath 'sc.exe' -ArgumentList @('query', 'GroupGuardSvc')) -ne 0) { break }
                Start-Sleep -Seconds 1
            }
        }

        if ($DedicatedAccount) {
            $account = 'gg_svc'
            $secure = New-GGServicePassword
            $existingUser = Get-LocalUser -Name $account -ErrorAction SilentlyContinue
            if ($null -eq $existingUser) {
                New-LocalUser -Name $account -Password $secure -FullName 'GroupGuard service' `
                    -Description 'GroupGuard, dedicated service identity' -AccountNeverExpires `
                    -PasswordNeverExpires -ErrorAction Stop | Out-Null
            } else {
                Set-LocalUser -Name $account -Password $secure -ErrorAction Stop
            }
            # The logon right is granted before the service is created, not
            # after: the SCM checks it when the service starts, and starting is
            # what the caller does next.
            [void](Grant-GGServiceLogonRight -Principal ('{0}\{1}' -f $env:COMPUTERNAME, $account) `
                    -DenyOtherLogon -Confirm:$false)
            # Plaintext lives only inside this block, for the single sc.exe call.
            # The block emits nothing but the exit code, so it is the return.
            $created = [int](Invoke-GGWithPlaintext -Secure $secure -Action {
                    param([string]$Plain)
                    Invoke-GGNative -FilePath 'sc.exe' -ArgumentList @(
                        'create', 'GroupGuardSvc', 'binPath=', $binPath, 'start=', 'auto',
                        'obj=', ".\$account", 'password=', $Plain, 'DisplayName=', 'GroupGuard')
                })
            if (-not (Add-GGAdminMember -MemberName ('{0}\{1}' -f $env:COMPUTERNAME, $account) -Confirm:$false)) {
                Write-Warning ('{0} is not a member of {1}, group management will fail' -f $account, $adminGroup)
            }
        } else {
            # Virtual service account. The per-service SID exists once the
            # service is created with obj= "NT SERVICE\GroupGuardSvc", so the
            # logon right is granted after creation here, unlike the dedicated
            # account. The SCM grants it implicitly at creation, but implicitly
            # is not durably: any later secedit pass over USER_RIGHTS that does
            # not carry the right forward silently takes it away again, which is
            # how this service came to fail with 7041 on a host it had run on.
            $created = (Invoke-GGNative -FilePath 'sc.exe' -ArgumentList @(
                    'create', 'GroupGuardSvc', 'binPath=', $binPath, 'start=', 'auto',
                    'obj=', 'NT SERVICE\GroupGuardSvc', 'DisplayName=', 'GroupGuard'))
            if ($created -eq 0) {
                [void](Grant-GGServiceLogonRight -Principal 'NT SERVICE\GroupGuardSvc' -Confirm:$false)
            }
            if (-not (Add-GGAdminMember -MemberName 'NT SERVICE\GroupGuardSvc' -Confirm:$false)) {
                Write-Warning ('NT SERVICE\GroupGuardSvc is not a member of {0}, group management will fail' -f $adminGroup)
            }
        }

        if ($created -ne 0) {
            # 1072 is "marked for deletion", 1073 is "already exists". Reporting
            # success here would leave the operator believing in a second
            # execution path that was never created.
            Write-Warning ('sc create returned {0}, the service was not created' -f $created)
            return $false
        }

        # The service identity is now a member of Administrators, which is the
        # exact condition this tool removes members for. Measured on the target:
        # the agent took its own dedicated account back out seconds after the
        # install and kept doing it, so the service lost the one right it needs.
        # Declaring the identity in the baseline allowlist is the same act an
        # operator performs with -AllowSid, and it is what lets the install
        # survive its own enforcement.
        $identity = 'NT SERVICE\GroupGuardSvc'
        if ($DedicatedAccount) { $identity = '{0}\{1}' -f $env:COMPUTERNAME, 'gg_svc' }
        $baselineFile = Join-Path $script:GGInstallRoot 'baseline.json'
        if (Test-Path -LiteralPath $baselineFile) {
            [void](Edit-GGAllowlist -Operation 'add' -GroupSid 'S-1-5-32-544' `
                    -Principal $identity -BaselineFile $baselineFile -Confirm:$false)
        }

        [void](Invoke-GGNative -FilePath 'sc.exe' -ArgumentList @(
                'failure', 'GroupGuardSvc', 'reset=', '0',
                'actions=', 'restart/5000/restart/5000/restart/5000'))
        # Start it, then confirm something is actually looping. The first start
        # was observed to leave the service Stopped with no loop on a host where
        # the identical call had worked minutes earlier, and an install that
        # reports success while nothing runs is the worst of both.
        $startedAt = [datetime]::Now
        $code = (Invoke-GGNative -FilePath 'sc.exe' -ArgumentList @('start', 'GroupGuardSvc'))
        $started = $false
        foreach ($attempt in 1..2) {
            for ($waited = 0; $waited -lt 20; $waited++) {
                if (@(Get-GGServiceLoopProcess).Count -gt 0) { $started = $true; break }
                Start-Sleep -Seconds 1
            }
            if ($started) { break }
            Write-GGOut ('service did not come up (sc start returned {0}), starting it again' -f $code)
            $code = (Invoke-GGNative -FilePath 'sc.exe' -ArgumentList @('start', 'GroupGuardSvc'))
        }
        if ($started) {
            Write-GGOut 'service loop running'
        } else {
            # The SCM knows why and this script does not, so ask it rather than
            # printing a generic failure. The one that cost the most time to
            # diagnose was 7041, a missing logon right, which says nothing about
            # itself anywhere else.
            Write-GGOut 'service is installed but its loop is not running; the tasks and Layer 1 still enforce. Run -Verify.'
            foreach ($reason in @(Get-GGServiceStartFailure -Since $startedAt)) {
                Write-GGOut ('  service control manager: {0}' -f $reason)
            }
        }
        return $true
    } catch {
        Write-Warning ('service install failed: {0}' -f $_.Exception.Message)
        return $false
    }
}

function Get-GGServiceStartFailure {
    <#
        The service control manager's own account of why the service did not
        start, for the window in which it was asked to. 7000 is the generic
        start failure, 7041 names a missing logon right and 7009 a timeout, and
        only the first line of each is worth printing.

        Returns nothing when the log is unreadable or empty, which is a normal
        outcome and not an error: this is a diagnostic aid on a failure path.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory = $true)][datetime]$Since
    )

    try {
        $events = @(Get-WinEvent -FilterHashtable @{
                LogName      = 'System'
                ProviderName = 'Service Control Manager'
                StartTime    = $Since.AddSeconds(-5)
            } -ErrorAction Stop)
    } catch {
        return @()
    }

    $messages = @()
    foreach ($record in $events) {
        if ($record.Id -notin @(7000, 7009, 7041)) { continue }
        $text = [string]$record.Message
        if ($text -notmatch 'GroupGuard') { continue }
        $first = @($text -split "`r?`n" | Where-Object { $_.Trim() })
        if ($first.Count -gt 0) {
            $messages += ('{0} ({1})' -f $first[0].Trim(), $record.Id)
        }
    }
    return @($messages)
}

function Get-GGUserRightHolder {
    <#
        The principals a user right currently holds, read from an exported
        security policy.

        Entries are returned exactly as the export wrote them. secedit accepts
        both "*SID" and a bare account name in the same list and writes back
        whichever it read, so normalizing here would rewrite parts of the policy
        this function was only asked to read.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory = $true)][string]$InfPath,
        [Parameter(Mandatory = $true)][string]$Right
    )

    $pattern = '^\s*{0}\s*=\s*(.*)$' -f [regex]::Escape($Right)
    foreach ($line in @(Get-Content -LiteralPath $InfPath -ErrorAction SilentlyContinue)) {
        if ($line -match $pattern) {
            $value = $Matches[1].Trim()
            if ([string]::IsNullOrWhiteSpace($value)) { return @() }
            return @($value -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        }
    }
    return @()
}

function Add-GGUserRightHolder {
    <#
        Adds a principal to a list of right holders without disturbing the rest
        of it, and without listing the same principal twice.

        Comparison is on the SID, because the two spellings of one principal do
        not match as text: secedit is given "*S-1-5-21-...-1013" and exports it
        back as "gg_svc", so a plain string compare reads its own previous write
        as a different holder and appends a duplicate on every install.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter()][AllowEmptyCollection()][string[]]$Holder = @(),
        [Parameter(Mandatory = $true)][string]$Sid
    )

    $existing = @($Holder)
    foreach ($entry in $existing) {
        $candidate = $entry.TrimStart('*')
        if ($candidate -eq $Sid) { return @($existing) }
        # A name that will not resolve is kept as it is rather than dropped: it
        # belongs to whoever put it there, not to this script.
        if ($candidate -notmatch '^S-1-') {
            if ((Resolve-GGPrincipalToSid -Principal $candidate) -eq $Sid) { return @($existing) }
        }
    }
    return @($existing + ('*{0}' -f $Sid))
}

function Grant-GGServiceLogonRight {
    <#
        Grants "log on as a service" to a service identity, and optionally denies
        interactive, network and remote logon to it, so it can run the service
        and do nothing else. Done through secedit because it needs no external
        tool and works on every Windows in scope.

        Every right written here is read first and merged. This is not a
        refinement: secedit /configure REPLACES a privilege list with what the
        INF names, it does not add to it. An earlier build of this script wrote
        SeServiceLogonRight = *<one sid> and left a real host holding exactly one
        holder for that right, which stops every other service that depends on
        it and, since NT SERVICE\ALL SERVICES was among the entries destroyed,
        stopped this service too on the next install -- event 7041, "the account
        does not have the Log on as a service right", on a host where the same
        install had worked an hour earlier.

        NT SERVICE\ALL SERVICES (S-1-5-80-0) is re-asserted for the same reason.
        It is the Windows default holder of this right and what lets any virtual
        service account log on, so putting it back repairs a host an earlier
        build damaged, and is a no-op on one it did not.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)][string]$Principal,
        [Parameter()][switch]$DenyOtherLogon
    )

    if (-not $PSCmdlet.ShouldProcess($Principal, 'grant service logon right')) { return $false }

    $sid = Resolve-GGPrincipalToSid -Principal $Principal
    if ([string]::IsNullOrWhiteSpace($sid)) {
        Write-Warning ('could not resolve {0} to a SID for rights assignment' -f $Principal)
        return $false
    }

    $stamp = [guid]::NewGuid().ToString('N').Substring(0, 8)
    $exportPath = Join-Path $env:TEMP ('gg-sec-read-' + $stamp + '.inf')
    $configPath = Join-Path $env:TEMP ('gg-sec-write-' + $stamp + '.inf')
    $dbPath = Join-Path $env:TEMP ('gg-sec-' + $stamp + '.sdb')
    try {
        $exported = (Invoke-GGNative -FilePath 'secedit.exe' -ArgumentList @(
                '/export', '/areas', 'USER_RIGHTS', '/cfg', $exportPath))
        if ($exported -ne 0 -or -not (Test-Path -LiteralPath $exportPath)) {
            # Merging is only possible against a policy we could read. Writing
            # the right anyway would be the exact destructive act described above.
            Write-Warning 'could not export the current user rights policy, logon right left unchanged'
            return $false
        }

        $service = Get-GGUserRightHolder -InfPath $exportPath -Right 'SeServiceLogonRight'
        $service = Add-GGUserRightHolder -Holder $service -Sid 'S-1-5-80-0'
        $service = Add-GGUserRightHolder -Holder $service -Sid $sid

        $lines = @('SeServiceLogonRight = ' + ($service -join ','))
        if ($DenyOtherLogon) {
            foreach ($right in @('SeDenyInteractiveLogonRight', 'SeDenyNetworkLogonRight',
                    'SeDenyRemoteInteractiveLogonRight')) {
                $holder = Get-GGUserRightHolder -InfPath $exportPath -Right $right
                $holder = Add-GGUserRightHolder -Holder $holder -Sid $sid
                $lines += ($right + ' = ' + ($holder -join ','))
            }
        }

        $inf = @"
[Unicode]
Unicode=yes
[Version]
signature="`$CHICAGO`$"
Revision=1
[Privilege Rights]
$($lines -join "`r`n")
"@
        Set-Content -LiteralPath $configPath -Value $inf -Encoding Unicode
        $applied = (Invoke-GGNative -FilePath 'secedit.exe' -ArgumentList @(
                '/configure', '/db', $dbPath, '/cfg', $configPath, '/areas', 'USER_RIGHTS'))
        if ($applied -ne 0) {
            Write-Warning ('secedit returned {0} assigning the service logon right' -f $applied)
            return $false
        }
        return $true
    } catch {
        Write-Warning ('logon-right assignment failed: {0}' -f $_.Exception.Message)
        return $false
    } finally {
        Remove-Item -LiteralPath $exportPath -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $configPath -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $dbPath -Force -ErrorAction SilentlyContinue
    }
}

function Add-GGAdminMember {
    <#
        Adds a principal to the local Administrators group and reports whether
        it ended up there, which is not the same as whether the command
        succeeded: adding an account that is already a member returns 1378, and
        that is the desired state, not a failure. net.exe is used rather than
        Add-LocalGroupMember because it is the one that resolves virtual service
        accounts.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)][string]$MemberName
    )

    if (-not $PSCmdlet.ShouldProcess($MemberName, 'add to local Administrators')) { return $false }

    $adminGroup = Resolve-GGGroupName -GroupSid 'S-1-5-32-544'
    [void](Invoke-GGNative -FilePath 'net.exe' -ArgumentList @('localgroup', $adminGroup, $MemberName, '/add'))

    try {
        $sid = (New-Object System.Security.Principal.NTAccount($MemberName)).Translate(
            [System.Security.Principal.SecurityIdentifier]).Value
    } catch {
        Write-Verbose ('{0} does not resolve to a SID yet' -f $MemberName)
        return $false
    }

    $members = @(Get-GGGroupMember -GroupSid 'S-1-5-32-544' -Depth 1)
    foreach ($member in $members) {
        if ($member.Sid -eq $sid) { return $true }
    }
    return $false
}

function Enter-GGSingleInstance {
    <#
        Section 7. Two runs can overlap, and two processes removing the same
        member produce a spurious failure on the second, so a run takes a named
        lock first.

        Two things a bare Mutex does not survive. The lock is created by
        whichever identity runs first, normally SYSTEM, and every later run
        under another identity -- the service account, a dedicated task
        principal -- is denied it and dies in the constructor, so the descriptor
        is written explicitly here. And the name is readable in this script, so
        an adversary can create it first with a descriptor that denies us: the
        lock is an optimisation, never a condition of enforcing, so a denied
        lock is reported and the run proceeds without it.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter()][string]$LockName = 'Global\GroupGuard'
    )

    $state = @{ Mutex = $null; Held = $false; Busy = $false; Denied = $false; Reason = '' }

    $security = $null
    try {
        $security = New-Object System.Security.AccessControl.MutexSecurity
        foreach ($sid in @('S-1-5-32-544', 'S-1-5-18')) {
            $principal = New-Object System.Security.Principal.SecurityIdentifier($sid)
            $rule = New-Object System.Security.AccessControl.MutexAccessRule(
                $principal,
                [System.Security.AccessControl.MutexRights]::FullControl,
                [System.Security.AccessControl.AccessControlType]::Allow)
            $security.AddAccessRule($rule)
        }
    } catch {
        # An older host without the MutexSecurity type still gets a lock, just
        # the default descriptor.
        $security = $null
    }

    $created = $false
    try {
        if ($null -ne $security) {
            $state.Mutex = New-Object System.Threading.Mutex($false, $LockName, [ref]$created, $security)
        } else {
            $state.Mutex = New-Object System.Threading.Mutex($false, $LockName, [ref]$created)
        }
    } catch {
        # The name exists and its descriptor denies this identity. Either a
        # component running as someone else made it, or someone squatted it.
        $state.Denied = $true
        $state.Reason = $_.Exception.Message
        return $state
    }

    try {
        $state.Held = $state.Mutex.WaitOne(0)
    } catch [System.Threading.AbandonedMutexException] {
        # A previous holder died without releasing. The lock is ours.
        $state.Held = $true
    } catch {
        $state.Held = $false
        $state.Reason = $_.Exception.Message
    }
    if (-not $state.Held) { $state.Busy = $true }
    return $state
}

function Exit-GGSingleInstance {
    <#
        Releases a lock taken by Enter-GGSingleInstance. Safe to call on a state
        that never held it.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][hashtable]$State
    )

    if ($null -eq $State.Mutex) { return }
    if ($State.Held) {
        try { $State.Mutex.ReleaseMutex() } catch { Write-Verbose 'lock already released' }
    }
    $State.Mutex.Dispose()
    $State.Mutex = $null
    $State.Held = $false
}

function Connect-GGServiceControl {
    <#
        Reports SERVICE_RUNNING to the service control manager.

        A PowerShell loop launched by the SCM never connects to it, so the SCM
        times the start out after 30 seconds, kills the process and the second
        execution path of section 6.6 does not exist. Connecting needs
        StartServiceCtrlDispatcher and SetServiceStatus, which PowerShell cannot
        call directly, so the plumbing is compiled here: a dispatcher thread
        holds ServiceMain open for the life of the service while this script
        runs its loop on the main thread and polls StopRequested.

        Returns false when the process was not started by the SCM, which is the
        normal case for a bounded test run, and the caller carries on unchanged.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter()][string]$ServiceName = 'GroupGuardSvc',
        [Parameter()][int]$TimeoutSeconds = 15
    )

    if (-not ('GGServiceHost' -as [type])) {
        $source = @'
using System;
using System.Runtime.InteropServices;
using System.Threading;

public static class GGServiceHost
{
    private const int SERVICE_WIN32_OWN_PROCESS = 0x00000010;
    private const int SERVICE_STOPPED = 0x00000001;
    private const int SERVICE_STOP_PENDING = 0x00000003;
    private const int SERVICE_RUNNING = 0x00000004;
    private const int SERVICE_ACCEPT_STOP = 0x00000001;
    private const int SERVICE_ACCEPT_SHUTDOWN = 0x00000004;
    private const int SERVICE_CONTROL_STOP = 0x00000001;
    private const int SERVICE_CONTROL_SHUTDOWN = 0x00000005;

    [StructLayout(LayoutKind.Sequential)]
    private struct SERVICE_STATUS
    {
        public int dwServiceType;
        public int dwCurrentState;
        public int dwControlsAccepted;
        public int dwWin32ExitCode;
        public int dwServiceSpecificExitCode;
        public int dwCheckPoint;
        public int dwWaitHint;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SERVICE_TABLE_ENTRY
    {
        [MarshalAs(UnmanagedType.LPWStr)] public string lpServiceName;
        public IntPtr lpServiceProc;
    }

    private delegate void ServiceMainDelegate(int argc, IntPtr argv);
    private delegate void HandlerDelegate(int control);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool StartServiceCtrlDispatcherW(SERVICE_TABLE_ENTRY[] lpServiceTable);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr RegisterServiceCtrlHandlerW(string lpServiceName, HandlerDelegate lpHandlerProc);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool SetServiceStatus(IntPtr hServiceStatus, ref SERVICE_STATUS lpServiceStatus);

    // Both delegates are held in static fields on purpose: the SCM keeps the
    // native pointers, and a collected delegate is a crash.
    private static ServiceMainDelegate _serviceMain;
    private static HandlerDelegate _handler;
    private static IntPtr _statusHandle = IntPtr.Zero;
    private static readonly ManualResetEvent _ready = new ManualResetEvent(false);
    private static readonly ManualResetEvent _exit = new ManualResetEvent(false);
    private static volatile bool _stopRequested;
    private static volatile bool _connected;
    private static string _name;
    private static int _lastError;

    public static bool StopRequested { get { return _stopRequested; } }
    public static bool Connected { get { return _connected; } }
    public static int LastError { get { return _lastError; } }

    public static bool Connect(string serviceName, int timeoutSeconds)
    {
        if (_connected) { return true; }
        _name = serviceName;
        _serviceMain = new ServiceMainDelegate(ServiceMain);
        Thread dispatcher = new Thread(Dispatch);
        dispatcher.IsBackground = true;
        dispatcher.Start();
        _ready.WaitOne(timeoutSeconds * 1000);
        return _connected;
    }

    private static void Dispatch()
    {
        SERVICE_TABLE_ENTRY[] table = new SERVICE_TABLE_ENTRY[2];
        table[0].lpServiceName = _name;
        table[0].lpServiceProc = Marshal.GetFunctionPointerForDelegate(_serviceMain);
        table[1].lpServiceName = null;
        table[1].lpServiceProc = IntPtr.Zero;
        if (!StartServiceCtrlDispatcherW(table))
        {
            // 1063 is the ordinary answer when the process was started by hand
            // rather than by the SCM.
            _lastError = Marshal.GetLastWin32Error();
            _ready.Set();
        }
    }

    private static void ServiceMain(int argc, IntPtr argv)
    {
        _handler = new HandlerDelegate(ControlHandler);
        _statusHandle = RegisterServiceCtrlHandlerW(_name, _handler);
        if (_statusHandle == IntPtr.Zero)
        {
            _lastError = Marshal.GetLastWin32Error();
            _ready.Set();
            return;
        }
        Report(SERVICE_RUNNING, 0);
        _connected = true;
        _ready.Set();
        // ServiceMain returning ends the service, so it waits here for the
        // script loop to finish.
        _exit.WaitOne();
        Report(SERVICE_STOPPED, 0);
    }

    private static void ControlHandler(int control)
    {
        if (control == SERVICE_CONTROL_STOP || control == SERVICE_CONTROL_SHUTDOWN)
        {
            _stopRequested = true;
            Report(SERVICE_STOP_PENDING, 30000);
            return;
        }
        Report(_stopRequested ? SERVICE_STOP_PENDING : SERVICE_RUNNING, 0);
    }

    private static void Report(int state, int waitHint)
    {
        if (_statusHandle == IntPtr.Zero) { return; }
        SERVICE_STATUS status = new SERVICE_STATUS();
        status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
        status.dwCurrentState = state;
        status.dwControlsAccepted = 0;
        if (state == SERVICE_RUNNING)
        {
            status.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
        }
        status.dwWin32ExitCode = 0;
        status.dwServiceSpecificExitCode = 0;
        status.dwCheckPoint = 0;
        status.dwWaitHint = waitHint;
        SetServiceStatus(_statusHandle, ref status);
    }

    public static void Disconnect()
    {
        _exit.Set();
    }
}
'@
        try {
            Add-Type -TypeDefinition $source -Language CSharp -ErrorAction Stop
        } catch {
            Write-Warning ('service control plumbing did not compile: {0}' -f $_.Exception.Message)
            return $false
        }
    }

    try {
        return [GGServiceHost]::Connect($ServiceName, $TimeoutSeconds)
    } catch {
        Write-Warning ('service control connect failed: {0}' -f $_.Exception.Message)
        return $false
    }
}

function Disconnect-GGServiceControl {
    <#
        Lets ServiceMain return, which reports SERVICE_STOPPED and ends the
        service cleanly rather than leaving the SCM to time it out.
    #>
    [CmdletBinding()]
    param()

    if (-not ('GGServiceHost' -as [type])) { return }
    try { [GGServiceHost]::Disconnect() } catch { Write-Verbose 'service control already disconnected' }
}

function Get-GGServiceBaseline {
    <#
        Rereads the baseline when the file on disk has changed.

        The service runs for days. Its baseline was read once at startup, so
        anything that rewrites baseline.json -- an operator capturing a new one,
        or the -AllowSid and -DenySid verbs, which is the whole point of those
        verbs -- had no effect on the running loop, which went on enforcing the
        picture it read at boot. The scheduled runs never had this problem
        because each one starts by reading the file.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $true)][AllowNull()][hashtable]$Current,
        [Parameter(Mandatory = $true)][ref]$Stamp
    )

    $result = @{ Baseline = $Current; Reloaded = $false }

    $written = [datetime]::MinValue
    try {
        if (Test-Path -LiteralPath $FilePath) {
            $written = (Get-Item -LiteralPath $FilePath -ErrorAction Stop).LastWriteTimeUtc
        }
    } catch {
        return $result
    }

    if ($written -eq $Stamp.Value) { return $result }

    try {
        $result.Baseline = Import-GGBaseline -FilePath $FilePath
        $Stamp.Value = $written
        $result.Reloaded = $true
    } catch {
        # A half-written file during a capture is read again on the next pass.
        Write-Verbose ('baseline not readable yet: {0}' -f $_.Exception.Message)
    }
    return $result
}

function Get-GGServiceStopMarker {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    return (Join-Path $script:GGInstallRoot 'service.stop')
}

function Test-GGServiceStopRequested {
    <#
        True once the service has been asked to stop, by either route.

        The SCM route only reaches us when the SCM delivers the control to the
        process holding the handler. The service binary is cmd.exe with
        powershell.exe underneath, and the control goes to the process the SCM
        launched, so sc stop answers 1061 and our handler never fires. The
        marker file is the route that always works, and it is what uninstall
        and reinstall use.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    if (Test-Path -LiteralPath (Get-GGServiceStopMarker)) { return $true }
    if (-not ('GGServiceHost' -as [type])) { return $false }
    try { return [GGServiceHost]::StopRequested } catch { return $false }
}

function Stop-GGServiceProcess {
    <#
        Stops a running service loop and returns once nothing is left of it.

        Asks through the marker first so the loop finishes its pass and reports
        SERVICE_STOPPED, then kills whatever is still there. Uninstall and
        reinstall both need this: an orphaned loop would keep enforcing against
        a configuration that no longer exists.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([bool])]
    param(
        [Parameter()][int]$TimeoutSeconds = 30
    )

    if (-not $PSCmdlet.ShouldProcess('GroupGuard service loop', 'stop')) { return $false }

    $marker = Get-GGServiceStopMarker
    Set-Content -LiteralPath $marker -Value 'stop' -Encoding ASCII -ErrorAction SilentlyContinue
    [void](Invoke-GGNative -FilePath 'sc.exe' -ArgumentList @('stop', 'GroupGuardSvc'))

    $deadline = [datetime]::UtcNow.AddSeconds($TimeoutSeconds)
    while ([datetime]::UtcNow -lt $deadline) {
        if (@(Get-GGServiceLoopProcess).Count -eq 0) { break }
        Start-Sleep -Seconds 1
    }

    $stubborn = @(Get-GGServiceLoopProcess)
    foreach ($process in $stubborn) {
        try {
            Stop-Process -Id $process.ProcessId -Force -ErrorAction Stop
        } catch {
            Write-Verbose ('could not stop process {0}' -f $process.ProcessId)
        }
    }

    Remove-Item -LiteralPath $marker -Force -ErrorAction SilentlyContinue
    return (@(Get-GGServiceLoopProcess).Count -eq 0)
}

function Get-GGServiceLoopProcess {
    <#
        The processes running the service loop, identified by their command
        line rather than by the SCM, which does not see the child it never
        launched.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param()

    $found = @()
    try {
        $all = @(Get-CimInstance -ClassName Win32_Process -Filter 'Name="powershell.exe"' -ErrorAction Stop)
    } catch {
        return @()
    }

    foreach ($process in $all) {
        $line = [string]$process.CommandLine
        if ($line -match '-Mode\s+Service' -and $line -match [regex]::Escape($script:GGInstallRoot)) {
            $found += $process
        }
    }
    return @($found)
}

function Wait-GGServiceInterval {
    <#
        Sleeps in one-second slices so a stop request is answered inside the
        SCM's window instead of after a full reconcile interval.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)][int]$Seconds
    )

    for ($elapsed = 0; $elapsed -lt $Seconds; $elapsed++) {
        if (Test-GGServiceStopRequested) { return $false }
        Start-Sleep -Seconds 1
    }
    return -not (Test-GGServiceStopRequested)
}

function Invoke-GGServiceMode {
    <#
        The internal loop the service runs. It does the reconcile and watchdog
        duties on their own timers rather than through the Task Scheduler, so it
        keeps working when Schedule is stopped. Runs until the host stops it, or
        until MaxSeconds where a bounded run is wanted for testing.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([int])]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Config,
        [Parameter(Mandatory = $true)][hashtable]$BaselineData,
        [Parameter(Mandatory = $true)][string]$ServiceConfigFile,
        [Parameter()][AllowEmptyCollection()][string[]]$InlineSid = @(),
        [Parameter()][string]$TaskPrincipal = 'S-1-5-18',
        [Parameter()][switch]$DryRunRequested,
        [Parameter()][int]$MaxSeconds = 0
    )

    $reconcileSeconds = [int](Get-GGConfigValue -Config $Config -Key 'intervals.reconcileSeconds' -Fallback 20)
    $watchdogSeconds = [int](Get-GGConfigValue -Config $Config -Key 'intervals.watchdogSeconds' -Fallback 60)
    $enforcing = Test-GGEnforcing -Config $Config -DryRunRequested:$DryRunRequested

    $start = [datetime]::UtcNow
    $lastWatchdog = [datetime]::MinValue

    # A stop marker left by a previous run would stop this one before it did
    # anything, and a second loop would double every removal attempt.
    Remove-Item -LiteralPath (Get-GGServiceStopMarker) -Force -ErrorAction SilentlyContinue
    $others = @(Get-GGServiceLoopProcess | Where-Object { $_.ProcessId -ne $PID })
    if ($others.Count -gt 0) {
        Write-Verbose 'another service loop is already running, exiting'
        return 0
    }

    # Report to the SCM before the first reconcile, because the 30 second start
    # window is spent whether or not the first pass has finished. A bounded test
    # run is not under the SCM and simply gets false.
    $underScm = Connect-GGServiceControl
    if (-not $underScm) {
        Write-Verbose 'not running under the service control manager, loop continues unsupervised'
    }

    $baselinePath = Join-Path $script:GGInstallRoot 'baseline.json'
    $baselineStamp = [datetime]::MinValue
    $working = $BaselineData

    while ($true) {
        $refresh = Get-GGServiceBaseline -FilePath $baselinePath -Current $working -Stamp ([ref]$baselineStamp)
        $working = $refresh.Baseline
        if ($refresh.Reloaded) {
            Write-GGLog -Config $Config -Record (New-GGRecord -EventId 9004 -Tier 'noise' -Severity 'low' -Field @{
                    component = 'serviceBaseline'
                    result    = 'baseline reloaded from disk'
                })
        }

        # The lock is taken per pass, not for the life of the service. Holding
        # it throughout would make every scheduled run a no-op and collapse the
        # two execution paths of section 6.6 into one, so a service that hung
        # while holding it would silently take the tasks down with it.
        $pass = Enter-GGSingleInstance
        if ($pass.Busy) {
            # A scheduled run is reconciling right now; this pass is redundant.
            Exit-GGSingleInstance -State $pass
            if ($MaxSeconds -gt 0 -and ([datetime]::UtcNow - $start).TotalSeconds -ge $MaxSeconds) { break }
            if (-not (Wait-GGServiceInterval -Seconds $reconcileSeconds)) { break }
            continue
        }

        try {
            $result = Invoke-GGReconcile -Config $Config -Baseline $working `
                -InlineSid $InlineSid -Enforce:$enforcing -Confirm:$false

            # Watchdog duties on the slower cadence, from inside the service, so
            # the tasks are recreated even with the Task Scheduler stopped.
            if (([datetime]::UtcNow - $lastWatchdog).TotalSeconds -ge $watchdogSeconds) {
                [void](Invoke-GGWatchdogMode -Config $Config -WatchdogConfigFile $ServiceConfigFile `
                    -TaskPrincipal $TaskPrincipal -DryRunRequested:$DryRunRequested -Confirm:$false)
                $lastWatchdog = [datetime]::UtcNow
            }
        } finally {
            Exit-GGSingleInstance -State $pass
        }

        $status = 'ok'
        if (-not $enforcing) { $status = 'dry' }
        if ($result.Failed -gt 0 -or $result.Reentry -ne 'ok') { $status = 'deg' }
        $zone = [string](Get-GGConfigValue -Config $Config -Key 'sinks.dns.zone' -Fallback '')
        if ($zone) { [void](Send-GGHeartbeat -Zone $zone -Status $status -Sequence $result.Sequence) }

        if ($MaxSeconds -gt 0 -and ([datetime]::UtcNow - $start).TotalSeconds -ge $MaxSeconds) { break }
        if (-not (Wait-GGServiceInterval -Seconds $reconcileSeconds)) { break }
    }

    Disconnect-GGServiceControl
    return 0
}

# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

$script:GGMutex = $null
$script:GGMutexHeld = $false
$exitCode = 0

try {
    $config = Get-GGEffectiveConfig -FilePath $ConfigPath `
        -EnforceRequested:$Enforce -DryRunRequested:$DryRun `
        -ProtectedSid $ProtectedSids -SyslogHost $SyslogServer `
        -SyslogPortNumber $SyslogPort -SyslogTransport $SyslogProtocol -BeaconZone $Beacon
    $baselinePath = Join-Path $script:GGInstallRoot 'baseline.json'

    # These switches select a parameter set by presence alone; their values
    # carry no further meaning once the set is resolved.
    [void]$Install; [void]$Uninstall; [void]$Baseline; [void]$Discover
    [void]$Verify; [void]$Report; [void]$HealthCheck; [void]$ShowConfig; [void]$TestConfig
    [void]$CheckPrivilege; [void]$QuickStart; [void]$CheckCompat; [void]$Rollback; [void]$All; [void]$WithService; [void]$ServicePassword; [void]$ExportPolicy

    # Section 7: the tasks can overlap, and two processes removing the same
    # member produce a spurious failure on the second.
    # Service mode is the exception: it runs for days and takes the lock per
    # reconcile pass instead, inside Invoke-GGServiceMode.
    if ($PSCmdlet.ParameterSetName -eq 'Run' -and $Mode -ne 'Service') {
        $lock = Enter-GGSingleInstance
        $script:GGMutex = $lock.Mutex
        $script:GGMutexHeld = $lock.Held
        if ($lock.Denied) {
            # Someone else owns the name with a descriptor that shuts us out.
            # Enforcing does not wait on a lock we are not allowed to take.
            Write-GGLog -Config $config -Record (New-GGRecord -EventId 9014 -Tier 'action' -Severity 'high' -Field @{
                    component = 'reentryLock'
                    result    = 'lock denied, run proceeding without it'
                    reason    = $lock.Reason
                })
        } elseif ($lock.Busy) {
            # Say so out loud. A scheduled run exiting quietly is correct, but an
            # operator running a mode by hand to see what it does gets exit 0 and
            # no action, and concludes the mode is broken. It is not: the live
            # agent is holding the lock.
            Write-GGOut 'another GroupGuard run holds the lock; nothing was done. Stop the service and the tasks first if you are running a mode by hand.'
            exit 0
        }
    }

    switch ($PSCmdlet.ParameterSetName) {
        'Install'     { $exitCode = Invoke-GGInstall -Config $config -ConfigFile $ConfigPath -TaskPrincipal $RunAsAccount -DryRunRequested:$DryRun -WithServiceRequested:$WithService -DedicatedServiceAccount:$ServicePassword }
        'Uninstall'   { $exitCode = Invoke-GGUninstall }
        'Baseline'    { $exitCode = Invoke-GGBaseline -Config $config -NoConfirm:$Force }
        'Discover'    { $exitCode = Invoke-GGDiscover -LookbackHours $Hours }
        'Verify'      { $exitCode = Invoke-GGVerify -Config $config }
        'HealthCheck' { $exitCode = Invoke-GGHealthCheck -Config $config }
        'Report'      { $exitCode = Invoke-GGReport -Config $config -LookbackHours $Hours }
        'ShowConfig'  { $exitCode = Invoke-GGShowConfig -Config $config }
        'SetConfig'   { $exitCode = Invoke-GGSetConfig -Assignment $SetConfig -FilePath $ConfigPath }
        'TestConfig'  { $exitCode = Invoke-GGTestConfig -FilePath $ConfigPath }
        'CheckPrivilege' { $exitCode = Show-GGPrivilege -Role 'Agent' }
        'CheckCompat'    { $exitCode = Show-GGCompat }
        'ExportPolicy'   {
            $exitCode = 1
            if (Export-GGPolicy -BaselineData (Import-GGBaseline -FilePath $baselinePath) -Confirm:$false) { $exitCode = 0 }
        }
        'AllowSid' {
            $exitCode = Edit-GGAllowlist -Operation 'add' -GroupSid $ForGroup -Principal $AllowSid -BaselineFile $baselinePath
        }
        'DenySid' {
            $exitCode = Edit-GGAllowlist -Operation 'remove' -GroupSid $ForGroup -Principal $DenySid -BaselineFile $baselinePath
        }
        'Rollback' {
            $sinceArg = $null
            if ($PSBoundParameters.ContainsKey('Since')) { $sinceArg = $Since }
            $exitCode = Invoke-GGRollbackVerb -SinceTime $sinceArg -JournalId $Id -Everything:$All
        }
        'QuickStart' {
            $exitCode = Invoke-GGQuickStart -Config $config -Keep $KeepSid `
                -NoConfirm:$Force -EnforceNow:$Enforce
        }
        'Run' {
            $baselineData = Import-GGBaseline -FilePath $baselinePath
            switch ($Mode) {
                'Trigger' {
                    $exitCode = Invoke-GGTriggerMode -Config $config -BaselineData $baselineData `
                        -InlineSid $AllowedSids -DryRunRequested:$DryRun
                }
                'Reconcile' {
                    $exitCode = Invoke-GGReconcileMode -Config $config -BaselineData $baselineData `
                        -InlineSid $AllowedSids -DryRunRequested:$DryRun
                }
                'Watchdog' {
                    $exitCode = Invoke-GGWatchdogMode -Config $config -WatchdogConfigFile $ConfigPath `
                        -TaskPrincipal $RunAsAccount -DryRunRequested:$DryRun -Confirm:$false
                }
                'Service' {
                    $exitCode = Invoke-GGServiceMode -Config $config -BaselineData $baselineData `
                        -ServiceConfigFile $ConfigPath -InlineSid $AllowedSids -TaskPrincipal $RunAsAccount `
                        -DryRunRequested:$DryRun -MaxSeconds $ServiceMaxSeconds -Confirm:$false
                }
                'Policy' {
                    $exitCode = Invoke-GGPolicyMode -Config $config -BaselineData $baselineData `
                        -DryRunRequested:$DryRun -Confirm:$false
                }
                default { $exitCode = 1 }
            }
        }
        default {
            $baselineData = Import-GGBaseline -FilePath $baselinePath
            $exitCode = Invoke-GGReconcileMode -Config $config -BaselineData $baselineData `
                -InlineSid $AllowedSids -DryRunRequested:$DryRun
        }
    }
} catch {
    Write-Error ('GroupGuard failed: {0}' -f $_.Exception.Message)
    $exitCode = 1
} finally {
    if ($null -ne $script:GGMutex) {
        if ($script:GGMutexHeld) {
            try { $script:GGMutex.ReleaseMutex() } catch { Write-Verbose 'lock already released' }
        }
        $script:GGMutex.Dispose()
    }
}

exit $exitCode
