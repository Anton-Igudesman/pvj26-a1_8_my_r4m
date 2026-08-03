<#
    GroupGuard functional test plan, section 14.

    Target a throwaway VM, or a pair of them for the Variant B cases. Several of
    these deliberately break the host: they clear the Security log, delete
    scheduled tasks, replace a System32 binary and plant an IFEO Debugger value.
    Nothing here belongs on a machine anyone cares about.

    Cases are grouped by what they need. Anything that cannot run in the current
    environment reports SKIP with the reason it was skipped, because "no
    finding" and "never ran" are different results and a harness that hides the
    difference is worse than no harness.

        -Destructive   run the cases that modify this host
        -TwoHost       run the Variant B cases, needs -PeerHost
        -Only <id>     run one case or a comma-separated list
        -List          print the plan and exit

    Safe cases run with no switches and touch nothing outside a temporary
    directory.
#>

[CmdletBinding()]
param(
    [switch]$Destructive,
    [switch]$TwoHost,
    [string]$PeerHost = '',
    [string[]]$Only = @(),
    [switch]$List,
    [string]$WorkRoot = '',
    [int]$SettleSeconds = 12
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

$script:Root = $PSScriptRoot
if (-not $WorkRoot) {
    $WorkRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('gg-test-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
}
$script:TestAccount = 'ggtestevil'
$script:Outcome = New-Object 'System.Collections.Generic.List[psobject]'

# The harness must run under whatever shell is hosting it. On a stock Windows
# box there is no pwsh, only powershell.exe, and that is the edition the tool
# actually targets.
$script:Shell = 'pwsh'
try {
    $own = (Get-Process -Id $PID).Path
    if ($own) { $script:Shell = $own }
} catch {
    $script:Shell = 'powershell'
}

function Write-GGOut {
    [CmdletBinding()]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '',
        Justification = 'Test output for an operator. The pipeline is reserved for the exit code.')]
    param(
        [Parameter(Mandatory = $true, ValueFromPipeline = $true)][AllowEmptyString()][string]$Text
    )

    process { Write-Host $Text }
}

function Test-GGWindows {
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    return ($env:OS -eq 'Windows_NT')
}

function Test-GGElevated {
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    if (-not (Test-GGWindows)) { return $false }
    try {
        $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
        return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

# ---------------------------------------------------------------------------
# Plan
# ---------------------------------------------------------------------------

function New-GGCase {
    [CmdletBinding()]
    [OutputType([psobject])]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Builds a plan entry in memory.')]
    param(
        [Parameter(Mandatory = $true)][int]$Id,
        [Parameter(Mandatory = $true)][string]$Title,
        [Parameter(Mandatory = $true)][ValidateSet('safe', 'destructive', 'twohost')][string]$Class,
        [Parameter(Mandatory = $true)][string]$Expect,
        [Parameter()][AllowNull()][scriptblock]$Action = $null
    )

    return [pscustomobject]@{
        Id     = $Id
        Title  = $Title
        Class  = $Class
        Expect = $Expect
        Action = $Action
    }
}

function Get-GGAgentLog {
    <#
        Reads the JSONL the agent under test is writing, so a case can assert on
        what the tool recorded rather than on what it printed.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter()][int]$WithinSeconds = 120
    )

    $path = Join-Path $WorkRoot 'gg.log'
    if (-not (Test-Path -LiteralPath $path)) { return @() }

    $after = [datetime]::UtcNow.AddSeconds(-1 * $WithinSeconds)
    $records = New-Object 'System.Collections.Generic.List[psobject]'
    foreach ($line in (Get-Content -LiteralPath $path -ErrorAction SilentlyContinue)) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        try {
            $record = ConvertFrom-Json -InputObject $line -ErrorAction Stop
        } catch {
            continue
        }
        if (@($record.PSObject.Properties).Count -eq 0) { continue }
        if (@($record.PSObject.Properties | ForEach-Object { $_.Name }) -notcontains 'ts') { continue }
        if (([datetime]$record.ts).ToUniversalTime() -lt $after) { continue }
        $records.Add($record)
    }
    return $records.ToArray()
}

function Test-GGSawEvent {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)][int]$EventId,
        [Parameter()][int]$WithinSeconds = 120,
        [Parameter()][string]$Contains = ''
    )

    foreach ($record in (Get-GGAgentLog -WithinSeconds $WithinSeconds)) {
        if ([int]$record.eventId -ne $EventId) { continue }
        if (-not $Contains) { return $true }
        $result = ''
        if (@($record.PSObject.Properties | ForEach-Object { $_.Name }) -contains 'result') { $result = [string]$record.result }
        $member = ''
        if (@($record.PSObject.Properties | ForEach-Object { $_.Name }) -contains 'memberSid') { $member = [string]$record.memberSid }
        if ($result -like ('*{0}*' -f $Contains) -or $member -like ('*{0}*' -f $Contains)) { return $true }
    }
    return $false
}

function New-GGTestAccount {
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([string])]
    param(
        [Parameter()][string]$Name = $script:TestAccount
    )

    if (-not $PSCmdlet.ShouldProcess($Name, 'create disposable local account')) { return '' }

    # Built directly into the SecureString from a cryptographic source. The
    # password for this disposable account never exists as a plaintext String,
    # so there is nothing in memory or in a transcript to recover.
    $password = New-Object System.Security.SecureString
    $entropy = New-Object byte[] 28
    $generator = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $generator.GetBytes($entropy)
    } finally {
        $generator.Dispose()
    }
    foreach ($byte in $entropy) { $password.AppendChar([char](48 + ($byte % 74))) }
    foreach ($required in @([char]'A', [char]'a', [char]'1', [char]'!')) { $password.AppendChar($required) }
    $password.MakeReadOnly()

    try {
        $existing = Get-LocalUser -Name $Name -ErrorAction SilentlyContinue
        if ($null -eq $existing) {
            New-LocalUser -Name $Name -Password $password -AccountNeverExpires -ErrorAction Stop | Out-Null
        }
        return (Get-LocalUser -Name $Name -ErrorAction Stop).SID.Value
    } catch {
        return ''
    }
}

function Remove-GGTestAccount {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter()][string]$Name = $script:TestAccount
    )

    if (-not $PSCmdlet.ShouldProcess($Name, 'remove disposable local account')) { return }
    try {
        Remove-LocalUser -Name $Name -ErrorAction Stop
    } catch {
        Write-Verbose 'test account already absent'
    }
}

function Add-GGTestMember {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string]$GroupSid,
        [Parameter(Mandatory = $true)][string]$MemberSid
    )

    if (-not $PSCmdlet.ShouldProcess($MemberSid, 'add to monitored group')) { return }
    $sid = New-Object System.Security.Principal.SecurityIdentifier($GroupSid)
    $group = $sid.Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
    Add-LocalGroupMember -Group $group -Member $MemberSid -ErrorAction SilentlyContinue
}

function Test-GGMemberPresent {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)][string]$GroupSid,
        [Parameter(Mandatory = $true)][string]$MemberSid
    )

    try {
        $sid = New-Object System.Security.Principal.SecurityIdentifier($GroupSid)
        $group = $sid.Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
        foreach ($member in (Get-LocalGroupMember -Group $group -ErrorAction Stop)) {
            if ($member.SID.Value -eq $MemberSid) { return $true }
        }
    } catch {
        return $false
    }
    return $false
}

$ADMIN = 'S-1-5-32-544'

$plan = @(
    # -- Detection and removal -------------------------------------------------
    (New-GGCase -Id 1 -Class destructive -Title 'Dry run detects but does not remove' `
        -Expect '9009 within 10 seconds, member still present' -Action {
            $sid = New-GGTestAccount -Confirm:$false
            Add-GGTestMember -GroupSid $ADMIN -MemberSid $sid -Confirm:$false
            Start-Sleep -Seconds $SettleSeconds
            $logged = Test-GGSawEvent -EventId 9009 -Contains $sid
            $present = Test-GGMemberPresent -GroupSid $ADMIN -MemberSid $sid
            return ($logged -and $present)
        }),
    (New-GGCase -Id 2 -Class destructive -Title 'Enforce removes the member' `
        -Expect '9001 and 9002, removed within 10 seconds' -Action {
            $sid = New-GGTestAccount -Confirm:$false
            Add-GGTestMember -GroupSid $ADMIN -MemberSid $sid -Confirm:$false
            Start-Sleep -Seconds $SettleSeconds
            return ((Test-GGSawEvent -EventId 9002 -Contains $sid) -and
                    -not (Test-GGMemberPresent -GroupSid $ADMIN -MemberSid $sid))
        }),
    (New-GGCase -Id 3 -Class destructive -Title 'Protected SID in a group it held at baseline is left alone' `
        -Expect 'no removal, reported in the Handled feed'),
    (New-GGCase -Id 4 -Class destructive -Title 'Nested group detected by reconciliation' `
        -Expect 'the nesting itself is the violation'),
    (New-GGCase -Id 5 -Class destructive -Title 'Three members added in one command' `
        -Expect 'three 9001, no double count from the preceding 4735'),
    (New-GGCase -Id 6 -Class destructive -Title 'Orphaned SID removed by the ADSI fallback' `
        -Expect 'Remove-LocalGroupMember fails, ADSI path succeeds'),

    # -- Self-defence ----------------------------------------------------------
    (New-GGCase -Id 7 -Class destructive -Title 'Audit subcategory disabled is re-armed' `
        -Expect '9005 and re-enable within 5 minutes'),
    (New-GGCase -Id 8 -Class destructive -Title 'Deleted task is recreated' `
        -Expect '9010 within 60 seconds' -Action {
            Unregister-ScheduledTask -TaskName 'GG-Trigger' -Confirm:$false -ErrorAction SilentlyContinue
            Start-Sleep -Seconds 75
            return ($null -ne (Get-ScheduledTask -TaskName 'GG-Trigger' -ErrorAction SilentlyContinue))
        }),
    (New-GGCase -Id 9 -Class destructive -Title 'Security log cleared, reconciliation unaffected' `
        -Expect 'members added during the gap are still caught'),
    (New-GGCase -Id 10 -Class destructive -Title 'Trigger and reconcile dead, Layer 1 still removes' `
        -Expect 'removal within 120 seconds via GG-Policy (Tier 2)'),
    (New-GGCase -Id 11 -Class destructive -Title 'Watchdog alone recreates the other tasks' `
        -Expect 'three tasks back within 60 seconds'),
    (New-GGCase -Id 12 -Class destructive -Title 'RID set to a privileged value' -Expect '9012 from the identity check'),

    # -- Volume and rate -------------------------------------------------------
    (New-GGCase -Id 13 -Class destructive -Title '20 disposable accounts then one high-value' `
        -Expect 'all removed, the breaker does not suppress the last one'),
    (New-GGCase -Id 14 -Class destructive -Title 'Same account re-added four times in five minutes' `
        -Expect 'four removals plus a high-severity alert naming the subject'),

    # -- Allowlist -------------------------------------------------------------
    (New-GGCase -Id 15 -Class safe -Title 'Missing provider path does not produce an empty allowed set' `
        -Expect 'no removals based on an empty set' -Action {
            . (Join-Path $script:Root 'GroupGuard.Core.ps1')
            $resolved = Resolve-GGAllowlist -GroupSid $ADMIN -Baseline (Import-GGBaseline -FilePath (Join-Path $WorkRoot 'absent.json'))
            # Unresolved is the safe state: the caller drops to alert-only rather
            # than treating an empty set as authoritative.
            return (-not $resolved.Resolved)
        }),
    (New-GGCase -Id 16 -Class safe -Title 'DNS provider record with an invalid MAC is rejected' -Expect '9007, record discarded'),

    # -- Persistence across restart -------------------------------------------
    (New-GGCase -Id 17 -Class destructive -Title 'Reboot resumes every task and the heartbeat sequence' `
        -Expect 'AtStartup triggers fire, seq continues from its persisted value'),
    (New-GGCase -Id 18 -Class destructive -Title 'Offline SAM change found at ShiftStart' `
        -Expect 'difference reported, no automatic removal, non-zero exit'),
    (New-GGCase -Id 19 -Class destructive -Title 'Script edited on disk is restored and enforcement continues' `
        -Expect '9013 and the member still removed'),

    # -- Tamper ----------------------------------------------------------------
    (New-GGCase -Id 20 -Class destructive -Title 'Service stopped, self-heals in five seconds' -Expect 'restart then removal'),
    (New-GGCase -Id 21 -Class destructive -Title 'Task Scheduler stopped, the service path removes' -Expect 'tasks recreated when Schedule returns'),
    (New-GGCase -Id 22 -Class destructive -Title 'Every task and the service deleted in the same second' `
        -Expect 'record the actual recovery time; this is the honest floor'),
    (New-GGCase -Id 23 -Class destructive -Title 'restricted.inf overwritten with an attacker list' `
        -Expect 'hash mismatch, regenerated from baseline, 9013, list not enforced'),
    (New-GGCase -Id 24 -Class destructive -Title 'baseline.json corrupted while unattended' `
        -Expect 'restored and still enforcing, not a drop to alert-only'),

    # -- Unattended ------------------------------------------------------------
    (New-GGCase -Id 25 -Class destructive -Title 'Simulated overnight, 20 actions in 30 minutes' `
        -Expect 'the ShiftStart timeline accounts for all 20'),
    (New-GGCase -Id 26 -Class destructive -Title 'Service logon identity added after ShiftEnd' `
        -Expect 'protected automatically and reported, not removed'),

    # -- Closed loop (Tier 3) --------------------------------------------------
    (New-GGCase -Id 27 -Class destructive -Title 'Probe fails after a medium-confidence removal' -Expect '9015 auto-revert, SID marked contested'),
    (New-GGCase -Id 28 -Class destructive -Title 'Same SID a second time' -Expect 'no second revert'),
    (New-GGCase -Id 29 -Class destructive -Title 'High-confidence removal, service dies anyway' `
        -Expect 'no revert, and an explicit log entry saying the removal was not the cause'),
    (New-GGCase -Id 30 -Class destructive -Title 'Probed service stopped with no removal' -Expect '9016 and no membership action'),
    (New-GGCase -Id 31 -Class destructive -Title 'Ten removals then -Rollback -All' -Expect 'exact restoration and a verifiable hash chain'),

    # -- Alerting --------------------------------------------------------------
    (New-GGCase -Id 32 -Class destructive -Title '30 removals across 3 hosts in 5 minutes' `
        -Expect 'zero interrupts, 30 Handled to every sink, all queryable'),
    (New-GGCase -Id 33 -Class destructive -Title '20 failed removals on one host' -Expect 'one rolled-up alert with a count'),
    (New-GGCase -Id 34 -Class destructive -Title 'Five classes across eight hosts in 15 minutes' `
        -Expect 'ceiling engages, one fleet alert, Handled feed still complete'),
    (New-GGCase -Id 35 -Class destructive -Title 'Agent killed' -Expect 'heartbeat-gap alert within 3 minutes'),
    (New-GGCase -Id 36 -Class safe -Title 'Every interrupt class carries an instruction line' `
        -Expect 'no class renders as unclassified' -Action {
            $console = Get-Content -Raw -LiteralPath (Join-Path $script:Root 'GroupGuard-Console.ps1')
            $start = $console.IndexOf('$script:InterruptClass = @{')
            $end = $console.IndexOf('}', $start)
            $classes = [regex]::Matches($console.Substring($start, $end - $start), "= '([^']+)'")
            $missing = @()
            foreach ($match in $classes) {
                if ($console -notmatch [regex]::Escape(("'" + $match.Groups[1].Value + "'")) ) { $missing += $match.Groups[1].Value }
                if ($console.IndexOf(("'" + $match.Groups[1].Value + "'"), $end) -lt 0) { $missing += $match.Groups[1].Value }
            }
            return ($missing.Count -eq 0)
        }),

    # -- Sinks -----------------------------------------------------------------
    (New-GGCase -Id 37 -Class safe -Title 'Syslog record parses as RFC 5424 and matches the 11.2 schema' `
        -Expect 'priority, timestamp, host, and the JSON body' -Action {
            . (Join-Path $script:Root 'GroupGuard.Core.ps1')
            $record = New-GGRecord -EventId 9002 -Tier 'handled' -Severity 'medium' -Field @{
                groupSid = $ADMIN; groupName = 'Administrators'; memberSid = 'S-1-5-21-1-2-3-1122'; result = 'removed' }
            foreach ($field in @('ts', 'tool', 'ver', 'host', 'variant', 'eventId', 'tier', 'severity')) {
                if (-not $record.ContainsKey($field)) { return $false }
            }
            # Absent fields are omitted rather than emitted as null.
            return (-not $record.ContainsKey('subjectSid'))
        }),
    (New-GGCase -Id 38 -Class destructive -Title 'Syslog listener stopped during 50 removals' `
        -Expect 'no removal delayed, queue behaves as specified'),

    # -- Re-entry paths --------------------------------------------------------
    (New-GGCase -Id 39 -Class destructive -Title 'sethc.exe replaced with cmd.exe' -Expect 'detected, restored from reference, 9017'),
    (New-GGCase -Id 40 -Class destructive -Title 'IFEO Debugger on utilman.exe' -Expect 'detected, deleted, 9017, rollback record'),
    (New-GGCase -Id 41 -Class destructive -Title 'IFEO Debugger on an unrelated binary' -Expect 'caught by the full enumeration diff'),

    # -- Configuration ---------------------------------------------------------
    (New-GGCase -Id 42 -Class safe -Title 'Missing config file falls back to compiled defaults' `
        -Expect 'the tool runs without failing' -Action {
            $output = & $script:Shell -NoProfile -File (Join-Path $script:Root 'GroupGuard.ps1') -TestConfig `
                -ConfigPath (Join-Path $WorkRoot 'no-such-file.json') -InstallRoot $WorkRoot 2>&1 | Out-String
            return ($output -match 'compiled defaults')
        }),
    (New-GGCase -Id 43 -Class safe -Title 'Invalid config fails -TestConfig with a non-zero exit' `
        -Expect 'the running tool keeps the last valid configuration' -Action {
            $bad = Join-Path $WorkRoot 'broken.json'
            Set-Content -LiteralPath $bad -Value '{ "profile": "staffed", ' -Encoding UTF8
            & $script:Shell -NoProfile -File (Join-Path $script:Root 'GroupGuard.ps1') -TestConfig `
                -ConfigPath $bad -InstallRoot $WorkRoot 2>&1 | Out-Null
            return ($LASTEXITCODE -ne 0)
        }),
    (New-GGCase -Id 44 -Class safe -Title 'SetConfig applies and ShowConfig reports the source as file' `
        -Expect 'in effect without a restart' -Action {
            $path = Join-Path $WorkRoot 'live.json'
            Copy-Item -LiteralPath (Join-Path $script:Root 'groupguard.config.json') -Destination $path -Force
            & $script:Shell -NoProfile -File (Join-Path $script:Root 'GroupGuard.ps1') `
                -SetConfig 'intervals.reconcileSeconds=10' -ConfigPath $path -InstallRoot $WorkRoot 2>&1 | Out-Null
            $shown = & $script:Shell -NoProfile -File (Join-Path $script:Root 'GroupGuard.ps1') -ShowConfig `
                -ConfigPath $path -InstallRoot $WorkRoot 2>&1 | Out-String
            return ($shown -match 'intervals\.reconcileSeconds\s+file\s+10')
        }),
    (New-GGCase -Id 45 -Class safe -Title 'Switching profile changes every behaviour in the 6.5 table' `
        -Expect 'mode, unattended and auto-revert all move together' -Action {
            $path = Join-Path $WorkRoot 'profile.json'
            Copy-Item -LiteralPath (Join-Path $script:Root 'groupguard.config.json') -Destination $path -Force
            & $script:Shell -NoProfile -File (Join-Path $script:Root 'GroupGuard.ps1') `
                -SetConfig 'profile=unattended' -ConfigPath $path -InstallRoot $WorkRoot 2>&1 | Out-Null
            $shown = & $script:Shell -NoProfile -File (Join-Path $script:Root 'GroupGuard.ps1') -ShowConfig `
                -ConfigPath $path -InstallRoot $WorkRoot 2>&1 | Out-String
            return (($shown -match 'enforcement\.mode\s+profile:unattended\s+enforce') -and
                    ($shown -match 'enforcement\.unattended\s+profile:unattended\s+True'))
        }),
    (New-GGCase -Id 46 -Class destructive -Title 'Five overnight interrupts replayed at ShiftStart' -Expect 'all five, in order, with counts'),

    # -- Protected SID semantics -----------------------------------------------
    (New-GGCase -Id 47 -Class destructive -Title 'Protected SID in a group it did NOT hold at baseline' `
        -Expect 'removed like any other, and an interrupt'),
    (New-GGCase -Id 48 -Class destructive -Title 'Protected SID back in a group it DID hold' -Expect 'no removal'),
    (New-GGCase -Id 49 -Class destructive -Title 'Identity anomaly on a non-service account while unattended' `
        -Expect 'account disabled, journaled, reversible'),
    (New-GGCase -Id 50 -Class destructive -Title 'Same against a service logon identity' `
        -Expect 'no disable, high severity, continued observation'),

    # -- Buffering -------------------------------------------------------------
    (New-GGCase -Id 51 -Class destructive -Title 'Network severed 20 minutes during 40 events' `
        -Expect 'enforcement unaffected, all 40 arrive in order with original timestamps'),
    (New-GGCase -Id 52 -Class destructive -Title 'Local queue filled past its cap' -Expect 'oldest dropped, logged, enforcement unaffected'),
    (New-GGCase -Id 53 -Class destructive -Title 'Syslog blocked at the network layer mid-removal' -Expect 'removal completes in the normal envelope'),

    # -- Console read plane ----------------------------------------------------
    (New-GGCase -Id 54 -Class safe -Title 'Agents keep enforcing with the console stopped' `
        -Expect 'the section 1.1 constraint; not optional' -Action {
            # Structural: no agent path may invoke, dot-source or wait on the
            # console. Naming it in an operator message is not a dependency, so
            # the check looks for calls rather than for the string.
            $agent = Get-Content -Raw -LiteralPath (Join-Path $script:Root 'GroupGuard.ps1')
            $core = Get-Content -Raw -LiteralPath (Join-Path $script:Root 'GroupGuard.Core.ps1')
            # A dot-source or call operator is the first non-space character on
            # its line. Anchoring there separates an invocation from the word
            # appearing inside an operator message.
            $invocation = '(?m)^\s*[.&]\s+\S*GroupGuard-Console|Import-Module[^\r\n]*GroupGuard-Console'
            return (($agent -notmatch $invocation) -and ($core -notmatch $invocation))
        }),
    (New-GGCase -Id 55 -Class safe -Title 'Read plane cannot modify any host with the control plane disabled' `
        -Expect 'refused before any remote call' -Action {
            $output = & $script:Shell -NoProfile -File (Join-Path $script:Root 'GroupGuard-Console.ps1') `
                -Verb restart-agent -Target WEB01 -Ingest (Join-Path $WorkRoot 'inbox') `
                -ConfigPath (Join-Path $WorkRoot 'absent.json') -StatePath (Join-Path $WorkRoot 'state.json') `
                -JournalPath (Join-Path $WorkRoot 'journal.jsonl') 2>&1 | Out-String
            return ($output -match 'control plane is disabled')
        }),
    (New-GGCase -Id 56 -Class safe -Title 'Duplicate records from two sources are counted once' `
        -Expect '9109 counts the discards' -Action {
            $inbox = Join-Path $WorkRoot 'dupe'
            New-Item -ItemType Directory -Path $inbox -Force | Out-Null
            $stamp = [datetime]::UtcNow.ToString('o')
            $line = ConvertTo-Json -Compress -InputObject @{
                ts = $stamp; tool = 'groupguard'; ver = '1.0'; host = 'WEB01'; variant = 'agent'
                eventId = 9002; tier = 'handled'; severity = 'medium'; result = 'removed' }
            Set-Content -LiteralPath (Join-Path $inbox 'gg.WEB01.jsonl') -Value @($line, $line, $line) -Encoding UTF8
            $output = & $script:Shell -NoProfile -File (Join-Path $script:Root 'GroupGuard-Console.ps1') -Feed `
                -Ingest $inbox -ConfigPath (Join-Path $WorkRoot 'absent.json') `
                -StatePath (Join-Path $WorkRoot 's56.json') -JournalPath (Join-Path $WorkRoot 'j56.jsonl') 2>&1 | Out-String
            # Three identical lines, one row.
            return ((([regex]::Matches($output, 'removed')).Count) -eq 1)
        }),
    (New-GGCase -Id 57 -Class safe -Title 'Out-of-order arrival is displayed in timestamp order' `
        -Expect 'ordered by ts, not by arrival' -Action {
            $inbox = Join-Path $WorkRoot 'order'
            New-Item -ItemType Directory -Path $inbox -Force | Out-Null
            $lines = @()
            foreach ($offset in @(10, 300, 60, 5, 120)) {
                $lines += ConvertTo-Json -Compress -InputObject @{
                    ts = [datetime]::UtcNow.AddSeconds(-1 * $offset).ToString('o')
                    tool = 'groupguard'; ver = '1.0'; host = 'WEB01'; variant = 'agent'
                    eventId = 9002; tier = 'handled'; severity = 'medium'
                    result = ('age' + $offset) }
            }
            Set-Content -LiteralPath (Join-Path $inbox 'gg.WEB01.jsonl') -Value $lines -Encoding UTF8
            $output = & $script:Shell -NoProfile -File (Join-Path $script:Root 'GroupGuard-Console.ps1') -Feed `
                -Ingest $inbox -ConfigPath (Join-Path $WorkRoot 'absent.json') `
                -StatePath (Join-Path $WorkRoot 's57.json') -JournalPath (Join-Path $WorkRoot 'j57.jsonl') 2>&1 | Out-String
            return ($output.IndexOf('age5') -lt $output.IndexOf('age300'))
        }),
    (New-GGCase -Id 58 -Class safe -Title 'A host with a clock 20 minutes ahead is flagged, not dropped' `
        -Expect 'skew flag, records still ingested' -Action {
            $inbox = Join-Path $WorkRoot 'skew'
            New-Item -ItemType Directory -Path $inbox -Force | Out-Null
            $line = ConvertTo-Json -Compress -InputObject @{
                ts = [datetime]::UtcNow.AddMinutes(20).ToString('o')
                tool = 'groupguard'; ver = '1.0'; host = 'SKEWED'; variant = 'agent'
                eventId = 9006; tier = 'noise'; severity = 'low'; seq = 1; status = 'ok'
                components = @{ taskTrigger = 'running' }; selfHealCount15m = 0; queueDepth = 0 }
            Set-Content -LiteralPath (Join-Path $inbox 'gg.SKEWED.jsonl') -Value $line -Encoding UTF8
            $output = & $script:Shell -NoProfile -File (Join-Path $script:Root 'GroupGuard-Console.ps1') -Fleet `
                -Ingest $inbox -ConfigPath (Join-Path $WorkRoot 'absent.json') `
                -StatePath (Join-Path $WorkRoot 's58.json') -JournalPath (Join-Path $WorkRoot 'j58.jsonl') 2>&1 | Out-String
            return (($output -match 'SKEWED') -and ($output -match 'clock skew'))
        }),
    (New-GGCase -Id 59 -Class safe -Title 'Malformed lines are counted and ingestion continues' `
        -Expect 'no view corrupted' -Action {
            $inbox = Join-Path $WorkRoot 'bad'
            New-Item -ItemType Directory -Path $inbox -Force | Out-Null
            $good = ConvertTo-Json -Compress -InputObject @{
                ts = [datetime]::UtcNow.ToString('o'); tool = 'groupguard'; ver = '1.0'
                host = 'WEB01'; variant = 'agent'; eventId = 9002; tier = 'handled'
                severity = 'medium'; result = 'survived' }
            Set-Content -LiteralPath (Join-Path $inbox 'gg.WEB01.jsonl') `
                -Value @('not json at all', '{"ts":"broken', $good, '{}') -Encoding UTF8
            $output = & $script:Shell -NoProfile -File (Join-Path $script:Root 'GroupGuard-Console.ps1') -Feed `
                -Ingest $inbox -ConfigPath (Join-Path $WorkRoot 'absent.json') `
                -StatePath (Join-Path $WorkRoot 's59.json') -JournalPath (Join-Path $WorkRoot 'j59.jsonl') 2>&1 | Out-String
            return ($output -match 'survived')
        }),
    (New-GGCase -Id 60 -Class safe -Title 'A forged health record cannot make the console act' `
        -Expect 'displayed, but no verb triggered by record content' -Action {
            $console = Get-Content -Raw -LiteralPath (Join-Path $script:Root 'GroupGuard-Console.ps1')
            $start = $console.IndexOf('function Invoke-GGAutoReactivate')
            $end = $console.IndexOf('# ---', $start)
            # The only console action gates on the STALE state, which is an
            # absence of records and cannot be produced by writing one.
            return ($console.Substring($start, $end - $start) -match "State -ne 'STALE'")
        }),
    (New-GGCase -Id 61 -Class safe -Title 'Console restart rebuilds every view from the stream' `
        -Expect 'only acknowledgements are persisted' -Action {
            $console = Get-Content -Raw -LiteralPath (Join-Path $script:Root 'GroupGuard-Console.ps1')
            # Ingest offsets must not be persisted, or a restarted console skips
            # everything it already read and rebuilds nothing.
            $start = $console.IndexOf('function Export-GGConsoleState')
            $end = $console.IndexOf('# ---', $start)
            $body = $console.Substring($start, $end - $start)
            return (($body -match 'Ack') -and ($body -notmatch 'Offset'))
        }),
    (New-GGCase -Id 62 -Class safe -Title 'All ingest sources unreachable reports blind, not healthy' `
        -Expect 'a header saying the console cannot read' -Action {
            $output = & $script:Shell -NoProfile -File (Join-Path $script:Root 'GroupGuard-Console.ps1') -Fleet `
                -Ingest (Join-Path $WorkRoot 'nowhere') -ConfigPath (Join-Path $WorkRoot 'absent.json') `
                -StatePath (Join-Path $WorkRoot 's62.json') -JournalPath (Join-Path $WorkRoot 'j62.jsonl') 2>&1 | Out-String
            return ($output -match 'BLIND')
        }),
    (New-GGCase -Id 63 -Class destructive -Title 'Two components down on one host, service down on another' `
        -Expect 'both DEGRADED with the correct reason, no session to either'),
    (New-GGCase -Id 64 -Class destructive -Title 'Host powered off' -Expect 'STALE within the configured intervals'),
    (New-GGCase -Id 65 -Class destructive -Title 'One host config changed' -Expect 'DRIFT against the fleet mode, 9108'),
    (New-GGCase -Id 66 -Class destructive -Title 'Acknowledged interrupt re-triggers' -Expect 'the acknowledgement does not suppress the new occurrence'),

    # -- Console control plane -------------------------------------------------
    (New-GGCase -Id 67 -Class safe -Title 'Unknown verb and injected argument both refused' `
        -Expect '9104 before any remote call' -Action {
            $base = @('-Ingest', (Join-Path $WorkRoot 'inbox'), '-ConfigPath', (Join-Path $WorkRoot 'absent.json'),
                      '-StatePath', (Join-Path $WorkRoot 's67.json'), '-JournalPath', (Join-Path $WorkRoot 'j67.jsonl'),
                      '-EnableControlPlane', '-WhatIf')
            $script = Join-Path $script:Root 'GroupGuard-Console.ps1'
            $one = & $script:Shell -NoProfile -File $script -Verb 'bogus' -Target 'WEB01' @base 2>&1 | Out-String
            $two = & $script:Shell -NoProfile -File $script -Verb 'run-verify' -Target 'WEB01;id' @base 2>&1 | Out-String
            return (($one -match 'rejected:') -and ($two -match 'rejected:'))
        }),
    (New-GGCase -Id 68 -Class safe -Title 'set-config-key outside the allowlist or out of range' `
        -Expect 'refused before anything leaves the console' -Action {
            $base = @('-Ingest', (Join-Path $WorkRoot 'inbox'), '-ConfigPath', (Join-Path $WorkRoot 'absent.json'),
                      '-StatePath', (Join-Path $WorkRoot 's68.json'), '-JournalPath', (Join-Path $WorkRoot 'j68.jsonl'),
                      '-EnableControlPlane', '-WhatIf')
            $script = Join-Path $script:Root 'GroupGuard-Console.ps1'
            $one = & $script:Shell -NoProfile -File $script -Verb 'set-config-key' -Target 'WEB01' -Value 'enforcement.mode=alert' @base 2>&1 | Out-String
            $two = & $script:Shell -NoProfile -File $script -Verb 'set-config-key' -Target 'WEB01' -Value 'intervals.reconcileSeconds=99999' @base 2>&1 | Out-String
            return (($one -match 'not in compiled allowlist') -and ($two -match 'out of range'))
        }),
    (New-GGCase -Id 69 -Class destructive -Title 'Verb with the journal path unwritable' -Expect 'the verb does not execute'),
    (New-GGCase -Id 70 -Class destructive -Title '-Target all against a 12-host fleet' -Expect 'confirmation naming 12, no action without it'),
    (New-GGCase -Id 71 -Class twohost -Title 'restart-agent recovers a host with tasks and service deleted' -Expect 'recovery and a journal entry'),
    (New-GGCase -Id 72 -Class twohost -Title 'redeploy-agent reinstalls after the files are deleted' -Expect 'prior configuration preserved'),
    (New-GGCase -Id 73 -Class destructive -Title 'restart-agent -Target stale -WhatIf' -Expect 'correct resolution, no action'),
    (New-GGCase -Id 74 -Class destructive -Title 'AutoReactivate escalates after two failed restarts' -Expect 'rate limited and journaled'),
    (New-GGCase -Id 75 -Class destructive -Title 'Permanently unreachable host with AutoReactivate' -Expect 'backoff, no indefinite retry'),
    (New-GGCase -Id 76 -Class destructive -Title 'restart-agent and AutoReactivate at the same host' -Expect 'the shared rate limit holds across both'),
    (New-GGCase -Id 77 -Class safe -Title 'No control verb is reachable over HTTP' `
        -Expect 'unreachable even with the control plane enabled' -Action {
            $console = Get-Content -Raw -LiteralPath (Join-Path $script:Root 'GroupGuard-Console.ps1')
            $start = $console.IndexOf('function Invoke-GGHttpPass')
            $end = $console.IndexOf('function Get-GGHttpPage')
            return ($console.Substring($start, $end - $start) -notmatch 'Invoke-GGVerb|Invoke-Command|Invoke-GGRemoteVerb')
        }),

    # -- Variant B -------------------------------------------------------------
    (New-GGCase -Id 78 -Class twohost -Title 'Collector removes over WinRM end to end' -Expect 'matching entries on both sides, under 15 seconds'),
    (New-GGCase -Id 79 -Class twohost -Title 'WinRM blocked from the collector' -Expect '9003 and an alert, not a hang')
)

# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

if ($List) {
    Write-GGOut 'GroupGuard functional test plan, section 14'
    Write-GGOut ''
    foreach ($case in $plan) {
        $automated = 'manual'
        if ($null -ne $case.Action) { $automated = 'auto' }
        Write-GGOut ('{0,3}  {1,-12} {2,-7} {3}' -f $case.Id, $case.Class, $automated, $case.Title)
    }
    Write-GGOut ''
    Write-GGOut ('{0} cases: {1} automated, {2} manual' -f $plan.Count,
        @($plan | Where-Object { $null -ne $_.Action }).Count,
        @($plan | Where-Object { $null -eq $_.Action }).Count)
    exit 0
}

New-Item -ItemType Directory -Path $WorkRoot -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $WorkRoot 'inbox') -Force | Out-Null

Write-GGOut 'GroupGuard functional test plan, section 14'
Write-GGOut ('work root: {0}' -f $WorkRoot)
if ($Destructive) {
    Write-GGOut ('DESTRUCTIVE cases enabled. This host will be modified. Settle time {0}s between action and assertion.' -f $SettleSeconds)
}
Write-GGOut ''

$selected = $plan
if ($Only.Count -gt 0) {
    $wanted = @()
    foreach ($entry in $Only) {
        foreach ($part in ($entry -split ',')) {
            $number = 0
            if ([int]::TryParse($part.Trim(), [ref]$number)) { $wanted += $number }
        }
    }
    $selected = @($plan | Where-Object { $wanted -contains $_.Id })
}

foreach ($case in $selected) {
    $caseOutcome = 'SKIP'
    $detail = ''

    if ($null -eq $case.Action) {
        $detail = 'no automation; run by hand on the VM. Expect: ' + $case.Expect
    } elseif ($case.Class -eq 'destructive' -and -not $Destructive) {
        $detail = 'modifies this host; pass -Destructive on a throwaway VM'
    } elseif ($case.Class -eq 'twohost' -and (-not $TwoHost -or -not $PeerHost)) {
        $detail = 'needs a second host; pass -TwoHost -PeerHost <name>'
    } elseif ($case.Class -ne 'safe' -and -not (Test-GGWindows)) {
        $detail = 'needs Windows'
    } elseif ($case.Class -eq 'destructive' -and -not (Test-GGElevated)) {
        $detail = 'needs an elevated session'
    } else {
        try {
            $passed = & $case.Action
            if ($passed) { $caseOutcome = 'PASS' } else { $caseOutcome = 'FAIL'; $detail = $case.Expect }
        } catch {
            $caseOutcome = 'FAIL'
            $detail = $_.Exception.Message
        }
    }

    $script:Outcome.Add([pscustomobject]@{ Id = $case.Id; Title = $case.Title; Outcome = $caseOutcome; Detail = $detail })
    Write-GGOut ('{0,-5} {1,3}  {2}' -f $caseOutcome, $case.Id, $case.Title)
    if ($caseOutcome -ne 'PASS' -and $detail) { Write-GGOut ('            {0}' -f $detail) }
}

if ($Destructive -and (Test-GGWindows)) {
    Remove-GGTestAccount -Confirm:$false
}

$passed = @($script:Outcome | Where-Object { $_.Outcome -eq 'PASS' }).Count
$failed = @($script:Outcome | Where-Object { $_.Outcome -eq 'FAIL' }).Count
$skipped = @($script:Outcome | Where-Object { $_.Outcome -eq 'SKIP' }).Count

Write-GGOut ''
Write-GGOut ('PASS {0}   FAIL {1}   SKIP {2}   of {3}' -f $passed, $failed, $skipped, $selected.Count)

if ($skipped -gt 0) {
    Write-GGOut ''
    Write-GGOut 'Skipped cases were not run and prove nothing. Coverage is the PASS count, not the absence of FAIL.'
}

if ($failed -gt 0) { exit 1 }
exit 0
