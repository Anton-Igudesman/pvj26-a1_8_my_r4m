<#
    GroupGuard administration console. Implements section 12.5 of the build
    specification.

    The read plane derives every view from records agents already push. This
    process never opens a session to an agent in order to read from it, and
    nothing it does is required for enforcement: killing it costs the fleet view
    and nothing else.

    The control plane is off unless -EnableControlPlane is passed. It is the one
    component in this system with reach across the fleet, which is why its verb
    list is compiled in rather than configured, and why no argument it accepts
    is ever assembled into a command string.
#>

[CmdletBinding(SupportsShouldProcess = $true, DefaultParameterSetName = 'Fleet')]
param(
    [Parameter(ParameterSetName = 'Fleet')]
    [switch]$Fleet,

    [Parameter(ParameterSetName = 'Feed')]
    [switch]$Feed,

    [Parameter(ParameterSetName = 'Interrupts')]
    [switch]$Interrupts,

    # -Host would shadow the $Host automatic variable, so the parameter is
    # HostName and -Host reaches it through the alias.
    [Parameter(ParameterSetName = 'HostView', Mandatory = $true)]
    [Alias('Host')]
    [string]$HostName,

    [Parameter(ParameterSetName = 'AttackShape')]
    [switch]$AttackShape,

    [Parameter(ParameterSetName = 'HealthCheck')]
    [switch]$HealthCheck,

    [Parameter(ParameterSetName = 'Report')]
    [switch]$Report,

    [Parameter(ParameterSetName = 'Report')]
    [string]$Path,

    [Parameter(ParameterSetName = 'Acknowledge', Mandatory = $true)]
    [string]$Acknowledge,

    [Parameter(ParameterSetName = 'Verb', Mandatory = $true)]
    [string]$Verb,

    [Parameter(ParameterSetName = 'Verb', Mandatory = $true)]
    [string]$Target,

    [Parameter(ParameterSetName = 'Verb')]
    [string]$Value,

    [Parameter(ParameterSetName = 'Http')]
    [switch]$Http,

    [Parameter(ParameterSetName = 'Http')]
    [int]$Port,

    # On loopback this is defence in depth rather than a fix: reading traffic on
    # 127.0.0.1 already requires being on the box with enough privilege to read
    # this process's memory and its JSONL files directly. It exists for estates
    # with a no-plaintext rule, and it costs a one-time certificate binding that
    # needs an administrator, which the read plane otherwise never does.
    [Parameter(ParameterSetName = 'Http')]
    [switch]$UseHttps,

    [string[]]$Ingest,

    [switch]$Follow,

    [datetime]$Since,

    [int]$Hours,

    [string]$Filter,

    [switch]$EnableControlPlane,

    [switch]$AutoReactivate,

    [string]$ConfigPath = 'C:\ProgramData\gg\groupguard.config.json',

    # The console's own state, not the agent's, so it lives with the operator
    # who runs it. Keeping it under the agent directory made acknowledging an
    # alert require administrator rights, and reading a screen is not an
    # administrative act.
    # Not $env:LOCALAPPDATA: it is undefined outside Windows, and Join-Path on a
    # null path throws while the parameter is still being bound, which makes the
    # script unloadable rather than merely misconfigured. This expression also
    # assigns nothing: a param() default that creates a variable leaks it into
    # the scope of anything that dot-sources this file, and the test suite and
    # the GUI both dot-source it.
    [string]$StatePath = (Join-Path (Join-Path $(
                if ([System.Environment]::GetFolderPath('LocalApplicationData')) {
                    [System.Environment]::GetFolderPath('LocalApplicationData')
                } else {
                    [System.IO.Path]::GetTempPath()
                }) 'GroupGuard') 'console-state.json'),

    [string]$JournalPath = 'C:\ProgramData\gg\console-journal.jsonl',

    # Journal entries name an operator, so this must never resolve to empty.
    [ValidateNotNullOrEmpty()]
    [string]$Operator = $(if ($env:USERNAME) { $env:USERNAME } elseif ($env:USER) { $env:USER } else { 'unknown' })
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

$script:ToolVersion = '1.0'
$script:HttpPending = $null

# Compiled, not configurable. Section 12.5.5.
$script:AllowedVerb = @(
    'restart-agent',
    'redeploy-agent',
    'run-verify',
    'set-profile',
    'set-config-key',
    'run-baseline',
    'rollback',
    'acknowledge-alert'
)

# set-config-key reaches a live enforcement input, so both the key and the value
# are constrained here rather than at the target.
$script:AllowedConfigKey = @{
    'intervals.reconcileSeconds'                 = @{ Type = 'int';  Min = 5;  Max = 3600 }
    'intervals.watchdogSeconds'                  = @{ Type = 'int';  Min = 15; Max = 3600 }
    'intervals.policySeconds'                    = @{ Type = 'int';  Min = 30; Max = 3600 }
    'intervals.heartbeatSeconds'                 = @{ Type = 'int';  Min = 10; Max = 600 }
    'intervals.identityCheckSeconds'             = @{ Type = 'int';  Min = 60; Max = 3600 }
    'intervals.allowlistRefreshSeconds'          = @{ Type = 'int';  Min = 30; Max = 3600 }
    'enforcement.recurseDepth'                   = @{ Type = 'int';  Min = 1;  Max = 10 }
    'enforcement.globalBreakerPer5Min'           = @{ Type = 'int';  Min = 1;  Max = 10000 }
    'enforcement.perMemberRemovalsBeforeEscalation' = @{ Type = 'int'; Min = 1; Max = 100 }
    'enforcement.autoRevertEnabled'              = @{ Type = 'bool' }
    'enforcement.maxRevertsPerSid'               = @{ Type = 'int';  Min = 0;  Max = 10 }
    'alerting.interruptCeilingPer15Min'          = @{ Type = 'int';  Min = 1;  Max = 100 }
    'alerting.dedupeWindowMinutes'               = @{ Type = 'int';  Min = 1;  Max = 240 }
    'reentry.enabled'                            = @{ Type = 'bool' }
    'reentry.remediate'                          = @{ Type = 'bool' }
    'probes.enabled'                             = @{ Type = 'bool' }
}

$script:AllowedProfile = @('staffed', 'unattended', 'conservative', 'aggressive')

$script:InterruptClass = @{
    9003 = 'removal failed'
    9004 = 'baseline tampered'
    9005 = 'audit tampered'
    9007 = 'allowlist rejected'
    9010 = 'component recreated'
    9014 = 'component unavailable'
    9017 = 're-entry path'
    9008 = 'global breaker'
    9011 = 'stopped forwarding'
    9012 = 'identity anomaly'
    9013 = 'integrity restored'
    9015 = 'auto-revert fired'
    9002 = 'domain group removal'
    9106 = 'agent unreachable'
    9108 = 'config drift'
}

# One line per interrupt class, per section 10.3. An interrupt without an
# instruction is a notification.
$script:InterruptAction = @{
    'removal failed'         = 'Log on to the host and remove the member by hand. Something privileged is live there.'
    'baseline tampered'      = 'The allowlist itself was edited. Confirm the current set before trusting any removal decision.'
    'audit tampered'         = 'Auditing or the Security log was interfered with. Reconciliation still runs; find who did it.'
    'allowlist rejected'     = 'A provider record failed verification. Check the zone or share it came from.'
    'component recreated'    = 'Something removed or disabled an agent component. Once is noise, repeated is an adversary.'
    'component unavailable'  = 'A supporting service is down. Confirm which coverage is lost before assuming the host is quiet.'
    're-entry path'          = 'An accessibility binary or IFEO Debugger was planted. Assume the host was owned and check for more.'
    'global breaker'         = 'Check the Handled feed for the flood shape before changing the breaker.'
    'stopped forwarding'     = 'Treat the host as unmonitored. Confirm the agent, then the network path.'
    'identity anomaly'       = 'Do not auto-remediate. Inspect the SID, its RID, sIDHistory and primaryGroupID.'
    'integrity restored'     = 'Third restoration in 15 minutes is sustained tampering. Investigate the host.'
    'auto-revert fired'      = 'A scored service degraded and a contested SID holds membership again. Triage now.'
    'domain group removal'   = 'The actor already held domain privilege. Membership is the symptom, not the cause.'
    'agent unreachable'      = 'No telemetry from this host. Absence of alerts from it now means nothing.'
    'config drift'           = 'Either a change nobody propagated, or a change nobody made.'
}

$script:DomainPrivilegedRid = @('-512', '-519', '-518', '-517', '-520', '-526', '-527')

# ---------------------------------------------------------------------------
# Configuration and state
# ---------------------------------------------------------------------------

function Get-GGConsoleConfig {
    <#
        Compiled defaults, then the console section of the agent config file if
        one is readable. A missing or corrupt file is not fatal: the console
        must start on a machine where no agent was ever installed.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory = $true)][string]$FilePath
    )

    $config = @{
        IngestPath        = @('C:\ProgramData\gg\inbox')
        StaleIntervals    = 3
        HeartbeatSeconds  = 30
        RefreshSeconds    = 5
        RetentionHours    = 72
        SkewToleranceMin  = 5
        MaxBytesPerPass   = 4MB
        FeedCapacity      = 2000
        DedupeWindowMin   = 10
        CeilingPer15Min   = 6
        ControlBind       = '127.0.0.1'
        ControlPort       = 8787
        ControlEnabled    = $false
        SyslogPort        = 0
        EventLogName      = ''
        ReactivateEnabled = $false
        ReactivateAttempts = 3
        EscalateAfter     = 2
    }

    if (Test-Path -LiteralPath $FilePath) {
        try {
            $raw = Get-Content -LiteralPath $FilePath -Raw -ErrorAction Stop
            $parsed = ConvertFrom-Json -InputObject $raw -ErrorAction Stop

            if ((Get-GGPropertyName -InputObject $parsed) -contains 'intervals') {
                if ((Get-GGPropertyName -InputObject $parsed.intervals) -contains 'heartbeatSeconds') {
                    $config.HeartbeatSeconds = [int]$parsed.intervals.heartbeatSeconds
                }
            }
            if ((Get-GGPropertyName -InputObject $parsed) -contains 'alerting') {
                $a = $parsed.alerting
                if ((Get-GGPropertyName -InputObject $a) -contains 'dedupeWindowMinutes') {
                    $config.DedupeWindowMin = [int]$a.dedupeWindowMinutes
                }
                if ((Get-GGPropertyName -InputObject $a) -contains 'interruptCeilingPer15Min') {
                    $config.CeilingPer15Min = [int]$a.interruptCeilingPer15Min
                }
            }
            if ((Get-GGPropertyName -InputObject $parsed) -contains 'console') {
                $c = $parsed.console
                if ((Get-GGPropertyName -InputObject $c) -contains 'ingestPaths')     { $config.IngestPath = @($c.ingestPaths) }
                if ((Get-GGPropertyName -InputObject $c) -contains 'staleIntervals')  { $config.StaleIntervals = [int]$c.staleIntervals }
                if ((Get-GGPropertyName -InputObject $c) -contains 'heartbeatSeconds'){ $config.HeartbeatSeconds = [int]$c.heartbeatSeconds }
                if ((Get-GGPropertyName -InputObject $c) -contains 'refreshSeconds')  { $config.RefreshSeconds = [int]$c.refreshSeconds }
                if ((Get-GGPropertyName -InputObject $c) -contains 'retentionHours')  { $config.RetentionHours = [int]$c.retentionHours }
                if ((Get-GGPropertyName -InputObject $c) -contains 'syslogPort')      { $config.SyslogPort = [int]$c.syslogPort }
                if ((Get-GGPropertyName -InputObject $c) -contains 'eventLogName')    { $config.EventLogName = [string]$c.eventLogName }
                if ((Get-GGPropertyName -InputObject $c) -contains 'controlPlane') {
                    $cp = $c.controlPlane
                    if ((Get-GGPropertyName -InputObject $cp) -contains 'enabled') { $config.ControlEnabled = [bool]$cp.enabled }
                    if ((Get-GGPropertyName -InputObject $cp) -contains 'bind')    { $config.ControlBind = [string]$cp.bind }
                    if ((Get-GGPropertyName -InputObject $cp) -contains 'port')    { $config.ControlPort = [int]$cp.port }
                }
                if ((Get-GGPropertyName -InputObject $c) -contains 'autoReactivate') {
                    $ar = $c.autoReactivate
                    if ((Get-GGPropertyName -InputObject $ar) -contains 'enabled') { $config.ReactivateEnabled = [bool]$ar.enabled }
                    if ((Get-GGPropertyName -InputObject $ar) -contains 'attemptsPerHostPer15Min') {
                        $config.ReactivateAttempts = [int]$ar.attemptsPerHostPer15Min
                    }
                    if ((Get-GGPropertyName -InputObject $ar) -contains 'escalateAfterFailedRestarts') {
                        $config.EscalateAfter = [int]$ar.escalateAfterFailedRestarts
                    }
                }
            }
        } catch {
            Write-Warning ("config unreadable, using compiled defaults: {0}" -f $_.Exception.Message)
        }
    }

    return $config
}

function Import-GGConsoleState {
    <#
        Acknowledgements and reactivation counters only. Ingest offsets are
        deliberately not persisted: every view has to be rebuildable by
        re-reading the sources, and a stored offset would make a restarted
        console skip everything it had already consumed. Re-reading is safe
        because record identity is checked on arrival.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory = $true)][string]$FilePath
    )

    $state = @{
        Offset      = @{}
        Ack         = @{}
        Reactivate  = @{}
        LastStart   = $null
    }

    if (-not (Test-Path -LiteralPath $FilePath)) { return $state }

    try {
        $parsed = ConvertFrom-Json -InputObject (Get-Content -LiteralPath $FilePath -Raw) -ErrorAction Stop
        foreach ($section in @('Ack', 'Reactivate')) {
            if ((Get-GGPropertyName -InputObject $parsed) -contains $section) {
                $table = @{}
                foreach ($prop in $parsed.$section.PSObject.Properties) {
                    $table[$prop.Name] = $prop.Value
                }
                $state[$section] = $table
            }
        }
        if ((Get-GGPropertyName -InputObject $parsed) -contains 'LastStart') { $state.LastStart = $parsed.LastStart }
    } catch {
        Write-Warning ("console state unreadable, starting clean: {0}" -f $_.Exception.Message)
    }

    return $state
}

function Export-GGConsoleState {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][hashtable]$State,
        [Parameter(Mandatory = $true)][string]$FilePath
    )

    if (-not $PSCmdlet.ShouldProcess($FilePath, 'write console state')) { return }

    try {
        $parent = Split-Path -Parent $FilePath
        if ($parent -and -not (Test-Path -LiteralPath $parent)) {
            New-Item -ItemType Directory -Path $parent -Force | Out-Null
        }
        $durable = @{
            Ack        = $State.Ack
            Reactivate = $State.Reactivate
            LastStart  = [datetime]::UtcNow.ToString('o')
        }
        $json = ConvertTo-Json -InputObject $durable -Depth 6 -Compress
        Set-Content -LiteralPath $FilePath -Value $json -Encoding UTF8
    } catch {
        Write-Warning ("could not persist console state: {0}" -f $_.Exception.Message)
    }
}

# ---------------------------------------------------------------------------
# Record store
# ---------------------------------------------------------------------------

function Get-GGStore {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()

    return @{
        Record    = New-Object 'System.Collections.Generic.List[psobject]'
        Seen      = New-Object 'System.Collections.Generic.HashSet[string]'
        Discarded = 0
        Malformed = 0
        Source    = @{}
        Skew      = @{}
    }
}

function Get-GGPropertyName {
    <#
        Property enumeration on an object with zero properties throws under
        Set-StrictMode, and ConvertFrom-Json produces exactly that for "{}".
        A single malformed line in an ingest file must not be able to stop the
        console, so every name lookup goes through here.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter()][AllowNull()][psobject]$InputObject
    )

    if ($null -eq $InputObject) { return @() }
    $names = New-Object 'System.Collections.Generic.List[string]'
    foreach ($property in $InputObject.PSObject.Properties) { $names.Add([string]$property.Name) }
    return $names.ToArray()
}

function ConvertTo-GGTime {
    <#
        Records carry ISO 8601 with an offset. Anything unparseable is treated
        as absent rather than as now: a fabricated timestamp must not be able to
        promote a record to the top of the timeline.
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter()][AllowNull()][string]$Text
    )

    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }

    $parsed = [datetime]::MinValue
    # AssumeUniversal covers a record written without an offset; AdjustToUniversal
    # normalizes the ones that carry one. RoundtripKind cannot be combined with
    # either, and would leave mixed-kind values that compare incorrectly.
    $styles = [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor
              [System.Globalization.DateTimeStyles]::AssumeUniversal

    if ([datetime]::TryParse($Text, [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$parsed)) {
        return $parsed.ToUniversalTime()
    }
    return $null
}

function Add-GGRecord {
    <#
        Identity is (host, ts, eventId, seq). An agent draining its queue after a
        partition re-sends records with their original timestamps, so duplicates
        are indistinguishable by content and must be caught on the key.

        Returns $true when the record was stored.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Store,
        [Parameter(Mandatory = $true)][AllowNull()][psobject]$Record,
        [Parameter(Mandatory = $true)][hashtable]$Config
    )

    if ($null -eq $Record) { $Store.Malformed++; return $false }

    $names = @(Get-GGPropertyName -InputObject $Record)
    if (($names -notcontains 'host') -or ($names -notcontains 'eventId')) {
        $Store.Malformed++
        return $false
    }

    $when = ConvertTo-GGTime -Text (Get-GGField -Record $Record -Name 'ts')
    if ($null -eq $when) { $Store.Malformed++; return $false }

    $seq = Get-GGField -Record $Record -Name 'seq'
    if ($null -eq $seq) { $seq = '' }

    $key = '{0}|{1:o}|{2}|{3}' -f $Record.host, $when, $Record.eventId, $seq
    if (-not $Store.Seen.Add($key)) {
        $Store.Discarded++
        return $false
    }

    # Skew is a correctness problem for every 15-minute window in this console,
    # so it is flagged rather than absorbed. The record is still stored.
    $skew = ($when - [datetime]::UtcNow).TotalMinutes
    if ($skew -gt $Config.SkewToleranceMin) {
        $Store.Skew[$Record.host] = [math]::Round($skew, 1)
    }

    Add-Member -InputObject $Record -NotePropertyName 'gg_ts' -NotePropertyValue $when -Force
    $Store.Record.Add($Record)
    return $true
}

function Get-GGField {
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter(Mandatory = $true)][psobject]$Record,
        [Parameter(Mandatory = $true)][string]$Name
    )

    if ((Get-GGPropertyName -InputObject $Record) -contains $Name) { return $Record.$Name }
    return $null
}

function Remove-GGExpiredRecord {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Store,
        [Parameter(Mandatory = $true)][int]$RetentionHours
    )

    if (-not $PSCmdlet.ShouldProcess('record store', 'prune expired records')) { return }

    $cutoff = [datetime]::UtcNow.AddHours(-1 * $RetentionHours)
    $keep = New-Object 'System.Collections.Generic.List[psobject]'
    foreach ($record in $Store.Record) {
        if ($record.gg_ts -ge $cutoff) { $keep.Add($record) }
    }
    $Store.Record = $keep
}

# ---------------------------------------------------------------------------
# Ingestion
# ---------------------------------------------------------------------------

function Read-GGInboxSource {
    <#
        Tails one append-only JSONL file from a persisted byte offset. A partial
        trailing line is left unconsumed so a record split across two ingest
        passes is not counted as malformed.

        The console opens with FileShare ReadWrite and never writes: an inbox
        file belongs to the agent that produces it.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $true)][hashtable]$State,
        [Parameter(Mandatory = $true)][hashtable]$Config
    )

    $offset = 0
    if ($State.Offset.ContainsKey($FilePath)) { $offset = [int64]$State.Offset[$FilePath] }

    $stream = $null
    $lines = @()
    try {
        $stream = New-Object System.IO.FileStream(
            $FilePath,
            [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::Read,
            [System.IO.FileShare]::ReadWrite)

        # A file shorter than the stored offset was rotated or replaced.
        if ($stream.Length -lt $offset) { $offset = 0 }

        $available = $stream.Length - $offset
        if ($available -le 0) { return @() }
        if ($available -gt $Config.MaxBytesPerPass) { $available = $Config.MaxBytesPerPass }

        [void]$stream.Seek($offset, [System.IO.SeekOrigin]::Begin)
        $buffer = New-Object byte[] ([int]$available)
        $read = $stream.Read($buffer, 0, [int]$available)
        $text = [System.Text.Encoding]::UTF8.GetString($buffer, 0, $read)

        # Splitting on newline always leaves a final element that is either the
        # empty string after a terminating newline or an unterminated record
        # still being written. Neither is a line, so the last element is always
        # dropped and its bytes are left unconsumed for the next pass.
        $parts = $text -split "`n"
        $complete = @()
        if ($parts.Count -gt 1) { $complete = $parts[0..($parts.Count - 2)] }

        $consumed = 0
        foreach ($line in $complete) { $consumed += [System.Text.Encoding]::UTF8.GetByteCount($line + "`n") }
        $State.Offset[$FilePath] = $offset + $consumed
        $lines = $complete
    } finally {
        if ($null -ne $stream) { $stream.Dispose() }
    }

    $out = New-Object 'System.Collections.Generic.List[psobject]'
    foreach ($line in $lines) {
        $trimmed = $line.Trim([char]13, [char]10, [char]32)
        if ([string]::IsNullOrWhiteSpace($trimmed)) { continue }
        try {
            $out.Add((ConvertFrom-Json -InputObject $trimmed -ErrorAction Stop))
        } catch {
            $out.Add($null)
        }
    }
    return $out.ToArray()
}

function Read-GGSyslogSource {
    <#
        Non-blocking drain of an RFC 5424 UDP listener. The structured payload is
        the section 11.2 JSON object, so everything up to the first brace is
        header and is discarded.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Store,
        [Parameter(Mandatory = $true)][int]$ListenPort
    )

    if ($ListenPort -le 0) { return @() }

    if (-not $Store.Source.ContainsKey('syslog')) {
        $client = New-Object System.Net.Sockets.UdpClient($ListenPort)
        $client.Client.ReceiveTimeout = 50
        $Store.Source['syslog'] = $client
    }

    $client = $Store.Source['syslog']
    $out = New-Object 'System.Collections.Generic.List[psobject]'
    $endpoint = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)

    while ($client.Available -gt 0) {
        try {
            $bytes = $client.Receive([ref]$endpoint)
            $text = [System.Text.Encoding]::UTF8.GetString($bytes)
            $brace = $text.IndexOf('{')
            if ($brace -lt 0) { $out.Add($null); continue }
            $out.Add((ConvertFrom-Json -InputObject $text.Substring($brace) -ErrorAction Stop))
        } catch {
            $out.Add($null)
        }
    }
    return $out.ToArray()
}

function Read-GGEventLogSource {
    <#
        Agent EventLog-sink records, read locally from Application or from
        ForwardedEvents when the console sits on the collector. The message body
        is the same section 11.2 object.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory = $true)][string]$LogName,
        [Parameter(Mandatory = $true)][hashtable]$State,
        [Parameter(Mandatory = $true)][int]$RetentionHours
    )

    if ([string]::IsNullOrWhiteSpace($LogName)) { return @() }

    $key = "eventlog:$LogName"
    $after = [datetime]::UtcNow.AddHours(-1 * $RetentionHours)
    if ($State.Offset.ContainsKey($key)) {
        $stored = ConvertTo-GGTime -Text ([string]$State.Offset[$key])
        if ($null -ne $stored) { $after = $stored }
    }

    $out = New-Object 'System.Collections.Generic.List[psobject]'
    try {
        $events = Get-WinEvent -FilterHashtable @{
            LogName      = $LogName
            ProviderName = 'GroupGuard'
            StartTime    = $after
        } -ErrorAction Stop

        foreach ($logEntry in ($events | Sort-Object -Property TimeCreated)) {
            $State.Offset[$key] = $logEntry.TimeCreated.ToUniversalTime().ToString('o')
            $message = $logEntry.Message
            if ([string]::IsNullOrWhiteSpace($message)) { continue }
            $brace = $message.IndexOf('{')
            if ($brace -lt 0) { $out.Add($null); continue }
            try {
                $out.Add((ConvertFrom-Json -InputObject $message.Substring($brace) -ErrorAction Stop))
            } catch {
                $out.Add($null)
            }
        }
    } catch [System.Exception] {
        # No matching events is not a failure state, and neither is a log that
        # does not exist on this machine.
        return @()
    }
    return $out.ToArray()
}

function Update-GGIngest {
    <#
        One pass across every configured source. Returns the number of records
        stored. An unreadable source is reported and skipped: a console that
        cannot read is not a fleet that is down.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Mutates the in-memory store and ingest offsets only. Prompting on a read pass would make -Follow unusable.')]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Store,
        [Parameter(Mandatory = $true)][hashtable]$State,
        [Parameter(Mandatory = $true)][hashtable]$Config,
        [Parameter(Mandatory = $true)][string[]]$SourcePath
    )

    $stored = 0
    $candidate = New-Object 'System.Collections.Generic.List[psobject]'
    $healthy = 0
    $total = 0

    foreach ($path in $SourcePath) {
        $total++
        try {
            if (Test-Path -LiteralPath $path -PathType Container) {
                foreach ($file in (Get-ChildItem -LiteralPath $path -Filter 'gg.*.jsonl' -File -ErrorAction Stop)) {
                    foreach ($record in (Read-GGInboxSource -FilePath $file.FullName -State $State -Config $Config)) {
                        $candidate.Add($record)
                    }
                }
                $healthy++
            } elseif (Test-Path -LiteralPath $path -PathType Leaf) {
                foreach ($record in (Read-GGInboxSource -FilePath $path -State $State -Config $Config)) {
                    $candidate.Add($record)
                }
                $healthy++
            } else {
                $Store.Source[$path] = 'unreachable'
                continue
            }
            $Store.Source[$path] = 'ok'
        } catch {
            $Store.Source[$path] = 'unreachable'
            Write-GGConsoleRecord -EventId 9102 -Tier 'action' -Severity 'medium' `
                -Message ("ingest source unreadable: {0}" -f $path) -Store $Store
        }
    }

    if ($Config.SyslogPort -gt 0) {
        $total++
        try {
            foreach ($record in (Read-GGSyslogSource -Store $Store -ListenPort $Config.SyslogPort)) {
                $candidate.Add($record)
            }
            $Store.Source['syslog'] = 'ok'
            $healthy++
        } catch {
            $Store.Source['syslog'] = 'unreachable'
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($Config.EventLogName)) {
        $total++
        try {
            $records = Read-GGEventLogSource -LogName $Config.EventLogName -State $State -RetentionHours $Config.RetentionHours
            foreach ($record in $records) { $candidate.Add($record) }
            $Store.Source[$Config.EventLogName] = 'ok'
            $healthy++
        } catch {
            $Store.Source[$Config.EventLogName] = 'unreachable'
        }
    }

    foreach ($record in $candidate) {
        if (Add-GGRecord -Store $Store -Record $record -Config $Config) { $stored++ }
    }

    $Store.Blind = ($total -gt 0 -and $healthy -eq 0)
    return $stored
}

function Write-GGConsoleRecord {
    <#
        Console-originated telemetry, 9101 to 9109. Same schema as an agent
        record so one SIEM parser covers both ranges.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][int]$EventId,
        [Parameter(Mandatory = $true)][string]$Tier,
        [Parameter(Mandatory = $true)][string]$Severity,
        [Parameter(Mandatory = $true)][string]$Message,
        [Parameter(Mandatory = $true)][hashtable]$Store,
        [Parameter()][string]$TargetHost
    )

    $record = [pscustomobject]@{
        ts       = [datetime]::UtcNow.ToString('o')
        tool     = 'groupguard'
        ver      = $script:ToolVersion
        host     = $env:COMPUTERNAME
        variant  = 'console'
        eventId  = $EventId
        tier     = $Tier
        severity = $Severity
        result   = $Message
    }
    if ($PSBoundParameters.ContainsKey('TargetHost') -and $TargetHost) {
        Add-Member -InputObject $record -NotePropertyName 'targetHost' -NotePropertyValue $TargetHost
    }

    $config = @{ SkewToleranceMin = 5 }
    [void](Add-GGRecord -Store $Store -Record $record -Config $config)
}

# ---------------------------------------------------------------------------
# Derived state
# ---------------------------------------------------------------------------

function Get-GGFleetState {
    <#
        One row per host that has ever reported inside the retention window.
        State precedence is STALE, DEGRADED, DRIFT, OK: a host can satisfy more
        than one and the most severe is the one that needs looking at.

        Drift is measured against the modal hash across reporting hosts rather
        than a console-side expectation, which would go stale silently.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Store,
        [Parameter(Mandatory = $true)][hashtable]$Config,
        [Parameter(Mandatory = $true)][hashtable]$InterruptTable
    )

    $now = [datetime]::UtcNow
    $window = $now.AddMinutes(-15)
    $staleAfter = $Config.StaleIntervals * $Config.HeartbeatSeconds

    $health = @{}
    $counter = @{}

    foreach ($record in $Store.Record) {
        $hostName = [string]$record.host
        if ([string]::IsNullOrWhiteSpace($hostName)) { continue }
        if ([string](Get-GGField -Record $record -Name 'variant') -eq 'console') { continue }

        if (-not $counter.ContainsKey($hostName)) {
            $counter[$hostName] = @{ Detected = 0; Removed = 0; Failed = 0; Reverted = 0 }
        }

        if ($record.gg_ts -ge $window) {
            switch ([int]$record.eventId) {
                9001 { $counter[$hostName].Detected++ }
                9002 { $counter[$hostName].Removed++ }
                9003 { $counter[$hostName].Failed++ }
                9015 { $counter[$hostName].Reverted++ }
                default { }
            }
        }

        if ([int]$record.eventId -eq 9006) {
            if ((-not $health.ContainsKey($hostName)) -or ($record.gg_ts -gt $health[$hostName].gg_ts)) {
                $health[$hostName] = $record
            }
        }
    }

    # Modal hash across reporting hosts defines the fleet expectation.
    $configHashCount = @{}
    $versionCount = @{}
    foreach ($record in $health.Values) {
        $configHash = [string](Get-GGField -Record $record -Name 'configHash')
        if ($configHash) {
            if (-not $configHashCount.ContainsKey($configHash)) { $configHashCount[$configHash] = 0 }
            $configHashCount[$configHash]++
        }
        $version = [string](Get-GGField -Record $record -Name 'version')
        if ($version) {
            if (-not $versionCount.ContainsKey($version)) { $versionCount[$version] = 0 }
            $versionCount[$version]++
        }
    }
    $modalConfigHash = Get-GGModalKey -Count $configHashCount
    $modalVersion = Get-GGModalKey -Count $versionCount

    $rows = New-Object 'System.Collections.Generic.List[psobject]'
    $allHost = @($counter.Keys) + @($health.Keys) | Sort-Object -Unique

    foreach ($hostName in $allHost) {
        $record = $null
        if ($health.ContainsKey($hostName)) { $record = $health[$hostName] }

        $counts = @{ Detected = 0; Removed = 0; Failed = 0; Reverted = 0 }
        if ($counter.ContainsKey($hostName)) { $counts = $counter[$hostName] }

        $state = 'OK'
        $note = ''
        $age = $null
        $profileName = ''
        $mode = ''
        $selfHeal = 0
        $queueDepth = 0
        $seq = ''

        if ($null -eq $record) {
            $state = 'STALE'
            $note = 'no health record in retention window'
        } else {
            $age = ($now - $record.gg_ts).TotalSeconds
            $profileName = [string](Get-GGField -Record $record -Name 'profile')
            $mode = [string](Get-GGField -Record $record -Name 'mode')
            $seq = [string](Get-GGField -Record $record -Name 'seq')

            $rawSelfHeal = Get-GGField -Record $record -Name 'selfHealCount15m'
            if ($null -ne $rawSelfHeal) { $selfHeal = [int]$rawSelfHeal }
            $rawQueue = Get-GGField -Record $record -Name 'queueDepth'
            if ($null -ne $rawQueue) { $queueDepth = [int]$rawQueue }

            $bad = @()
            $components = Get-GGField -Record $record -Name 'components'
            if ($null -ne $components) {
                foreach ($prop in $components.PSObject.Properties) {
                    if (@('running', 'ok') -notcontains [string]$prop.Value) {
                        $bad += ('{0}={1}' -f $prop.Name, $prop.Value)
                    }
                }
            }

            $configHash = [string](Get-GGField -Record $record -Name 'configHash')
            $version = [string](Get-GGField -Record $record -Name 'version')
            $drift = @()
            if ($modalConfigHash -and $configHash -and ($configHash -ne $modalConfigHash)) {
                $drift += ('config {0} != {1}' -f (Get-GGShortHash $configHash), (Get-GGShortHash $modalConfigHash))
            }
            if ($modalVersion -and $version -and ($version -ne $modalVersion)) {
                $drift += ('version {0}, fleet is {1}' -f $version, $modalVersion)
            }

            if ($age -gt $staleAfter) {
                $state = 'STALE'
                $note = ('no health record {0}, last seq {1}' -f (Format-GGAge -Seconds $age), $seq)
            } elseif ($bad.Count -gt 0 -or $selfHeal -gt 0 -or $queueDepth -gt 0) {
                $state = 'DEGRADED'
                $part = @()
                if ($bad.Count -gt 0)     { $part += ($bad -join ' ') }
                if ($selfHeal -gt 0)      { $part += ('self-healed {0}x' -f $selfHeal) }
                if ($queueDepth -gt 0)    { $part += ('queue {0}' -f $queueDepth) }
                $note = ($part -join ', ')
            } elseif ($drift.Count -gt 0) {
                $state = 'DRIFT'
                $note = ($drift -join ', ')
            }
        }

        $open = 0
        foreach ($interrupt in $InterruptTable.Values) {
            if ($interrupt.Host -eq $hostName -and -not $interrupt.Acknowledged) { $open++ }
        }

        $rows.Add([pscustomobject]@{
            Host       = $hostName
            State      = $state
            Profile    = $profileName
            Mode       = $mode
            AgeSeconds = $age
            Detected   = $counts.Detected
            Removed    = $counts.Removed
            Failed     = $counts.Failed
            Reverted   = $counts.Reverted
            Open       = $open
            Skewed     = $Store.Skew.ContainsKey($hostName)
            Note       = $note
        })
    }

    $order = @{ 'STALE' = 0; 'DEGRADED' = 1; 'DRIFT' = 2; 'OK' = 3 }
    return ($rows | Sort-Object -Property @{ Expression = { $order[$_.State] } }, 'Host')
}

function Get-GGModalKey {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Count
    )

    $best = ''
    $bestCount = 0
    foreach ($key in $Count.Keys) {
        if ($Count[$key] -gt $bestCount) {
            $best = $key
            $bestCount = $Count[$key]
        }
    }
    return $best
}

function Get-GGShortHash {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter()][AllowNull()][string]$Text
    )

    if ([string]::IsNullOrWhiteSpace($Text)) { return '' }
    if ($Text.Length -le 4) { return $Text }
    return $Text.Substring(0, 4)
}

function Get-GGShortSid {
    <#
        Elides the domain portion so a column of SIDs differs where it matters.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter()][AllowNull()][string]$Sid
    )

    if ([string]::IsNullOrWhiteSpace($Sid)) { return '' }
    $parts = $Sid -split '-'
    if ($parts.Count -lt 6) { return $Sid }
    return ('S-1-5-21-...-{0}' -f $parts[-1])
}

function Get-GGFeedEntry {
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Store,
        [Parameter()][datetime]$After = [datetime]::MinValue,
        [Parameter()][string]$Expression,
        [Parameter()][int]$Limit = 0
    )

    $out = New-Object 'System.Collections.Generic.List[psobject]'
    foreach ($record in $Store.Record) {
        if ([string](Get-GGField -Record $record -Name 'tier') -ne 'handled') { continue }
        if ($record.gg_ts -lt $After) { continue }
        if ($Expression -and -not (Test-GGFilter -Record $record -Expression $Expression)) { continue }
        $out.Add($record)
    }

    $sorted = @($out | Sort-Object -Property 'gg_ts' -Descending)
    if ($Limit -gt 0 -and $sorted.Count -gt $Limit) { $sorted = $sorted[0..($Limit - 1)] }
    return $sorted
}

function Test-GGFilter {
    <#
        Filter grammar is deliberately narrow: key=value pairs joined by commas,
        matched against the record fields. No expression is compiled and nothing
        is invoked, because the records being matched are partly attacker-shaped.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)][psobject]$Record,
        [Parameter(Mandatory = $true)][string]$Expression
    )

    foreach ($clause in ($Expression -split ',')) {
        $pair = $clause.Split('=', 2)
        if ($pair.Count -ne 2) { continue }
        $name = $pair[0].Trim()
        $wanted = $pair[1].Trim()
        $actual = [string](Get-GGField -Record $Record -Name $name)
        if ($actual -notlike ('*{0}*' -f $wanted)) { return $false }
    }
    return $true
}

function Get-GGAttackShape {
    <#
        Subject SIDs ranked by reach across hosts. This is the view that turns
        forty individual removals into one sentence about one account.
    #>
    [CmdletBinding()]
    [OutputType([psobject])]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Store,
        [Parameter()][int]$WindowMinutes = 60
    )

    $after = [datetime]::UtcNow.AddMinutes(-1 * $WindowMinutes)
    $bySubject = @{}
    $byMember = @{}

    foreach ($record in $Store.Record) {
        if ($record.gg_ts -lt $after) { continue }
        if (@(9001, 9002, 9003, 9009) -notcontains [int]$record.eventId) { continue }

        $subject = [string](Get-GGField -Record $record -Name 'subjectSid')
        if ($subject) {
            if (-not $bySubject.ContainsKey($subject)) {
                $bySubject[$subject] = @{
                    Host   = New-Object 'System.Collections.Generic.HashSet[string]'
                    Group  = New-Object 'System.Collections.Generic.HashSet[string]'
                    Count  = 0
                    First  = $record.gg_ts
                    Latest = $record.gg_ts
                }
            }
            $entry = $bySubject[$subject]
            [void]$entry.Host.Add([string]$record.host)
            $groupName = [string](Get-GGField -Record $record -Name 'groupName')
            if ($groupName) { [void]$entry.Group.Add($groupName) }
            $entry.Count++
            if ($record.gg_ts -lt $entry.First)  { $entry.First = $record.gg_ts }
            if ($record.gg_ts -gt $entry.Latest) { $entry.Latest = $record.gg_ts }
        }

        $member = [string](Get-GGField -Record $record -Name 'memberSid')
        if ($member) {
            if (-not $byMember.ContainsKey($member)) {
                $byMember[$member] = New-Object 'System.Collections.Generic.HashSet[string]'
            }
            [void]$byMember[$member].Add([string]$record.host)
        }
    }

    $subjectRow = New-Object 'System.Collections.Generic.List[psobject]'
    foreach ($sid in $bySubject.Keys) {
        $entry = $bySubject[$sid]
        $subjectRow.Add([pscustomobject]@{
            SubjectSid = $sid
            HostCount  = $entry.Host.Count
            Adds       = $entry.Count
            Group      = (@($entry.Group) -join ', ')
            First      = $entry.First
            Latest     = $entry.Latest
        })
    }

    $memberRow = New-Object 'System.Collections.Generic.List[psobject]'
    foreach ($sid in $byMember.Keys) {
        if ($byMember[$sid].Count -lt 2) { continue }
        $memberRow.Add([pscustomobject]@{
            MemberSid = $sid
            Host      = (@($byMember[$sid]) -join ' ')
        })
    }

    return [pscustomobject]@{
        Subject = @($subjectRow | Sort-Object -Property 'HostCount', 'Adds' -Descending)
        Reused  = @($memberRow | Sort-Object -Property 'MemberSid')
    }
}

# ---------------------------------------------------------------------------
# Interrupt lifecycle
# ---------------------------------------------------------------------------

function Get-GGInterruptTable {
    <#
        Section 10.3. Dedupe on (host, class, groupSid, memberSid); a repeat
        inside the dedupe window increments a counter on the existing entry
        rather than raising a new one.

        Acknowledgement is console-local and does not resolve anything. An
        occurrence after the acknowledgement time re-raises, because the operator
        acknowledged what they had seen, not what happened next.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Store,
        [Parameter(Mandatory = $true)][hashtable]$State,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][psobject[]]$FleetRow
    )

    $table = @{}

    foreach ($record in $Store.Record) {
        $tier = [string](Get-GGField -Record $record -Name 'tier')

        # Section 10.2 makes a successful removal from a domain-level group an
        # interrupt: the removal worked, but the actor already held domain
        # privilege to perform it. The rule is applied here as well as at the
        # agent so it still holds against an agent that predates it.
        $promote = $false
        if ([int](Get-GGField -Record $record -Name 'eventId') -eq 9002) {
            $groupSid = [string](Get-GGField -Record $record -Name 'groupSid')
            foreach ($rid in $script:DomainPrivilegedRid) {
                if ($groupSid.EndsWith($rid)) { $promote = $true }
            }
        }

        if ($tier -ne 'action' -and -not $promote) { continue }
        Add-GGInterruptEntry -Table $table -Record $record -State $State
    }

    # Console-raised interrupts. These are absences, which no agent can report
    # about itself, so they exist only here.
    foreach ($row in @($FleetRow | Where-Object { $null -ne $_ })) {
        if ($row.State -eq 'STALE') {
            $synthetic = [pscustomobject]@{
                ts       = [datetime]::UtcNow.ToString('o')
                host     = $row.Host
                eventId  = 9106
                tier     = 'action'
                severity = 'high'
                result   = $row.Note
            }
            Add-GGInterruptEntry -Table $table -Record $synthetic -State $State
        } elseif ($row.State -eq 'DRIFT') {
            $synthetic = [pscustomobject]@{
                ts       = [datetime]::UtcNow.ToString('o')
                host     = $row.Host
                eventId  = 9108
                tier     = 'action'
                severity = 'medium'
                result   = $row.Note
            }
            Add-GGInterruptEntry -Table $table -Record $synthetic -State $State
        }
    }

    return $table
}

function Add-GGInterruptEntry {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Table,
        [Parameter(Mandatory = $true)][psobject]$Record,
        [Parameter(Mandatory = $true)][hashtable]$State
    )

    $eventId = [int](Get-GGField -Record $Record -Name 'eventId')
    $class = 'unclassified'
    if ($script:InterruptClass.ContainsKey($eventId)) { $class = $script:InterruptClass[$eventId] }

    # A successful removal only interrupts when the group is domain-privileged.
    if ($eventId -eq 9002) {
        $groupSid = [string](Get-GGField -Record $Record -Name 'groupSid')
        $isDomain = $false
        foreach ($rid in $script:DomainPrivilegedRid) {
            if ($groupSid.EndsWith($rid)) { $isDomain = $true }
        }
        if (-not $isDomain) { return }
    }

    # Console-raised interrupts are synthesized here and have not been through
    # the store, so they carry no normalized timestamp yet.
    $when = Get-GGField -Record $Record -Name 'gg_ts'
    if ($null -eq $when) { $when = ConvertTo-GGTime -Text ([string](Get-GGField -Record $Record -Name 'ts')) }
    if ($null -eq $when) { return }

    $key = '{0}|{1}|{2}|{3}' -f $Record.host, $class,
        (Get-GGField -Record $Record -Name 'groupSid'),
        (Get-GGField -Record $Record -Name 'memberSid')

    if ($Table.ContainsKey($key)) {
        $entry = $Table[$key]
        $entry.Count++
        if ($when -lt $entry.First)  { $entry.First = $when }
        if ($when -gt $entry.Latest) { $entry.Latest = $when }
    } else {
        $action = 'Review the host timeline.'
        if ($script:InterruptAction.ContainsKey($class)) { $action = $script:InterruptAction[$class] }

        $Table[$key] = [pscustomobject]@{
            Key          = $key
            Host         = [string]$Record.host
            Class        = $class
            EventId      = $eventId
            GroupName    = [string](Get-GGField -Record $Record -Name 'groupName')
            MemberSid    = [string](Get-GGField -Record $Record -Name 'memberSid')
            SubjectSid   = [string](Get-GGField -Record $Record -Name 'subjectSid')
            Detail       = [string](Get-GGField -Record $Record -Name 'result')
            Count        = 1
            First        = $when
            Latest       = $when
            Instruction  = $action
            Acknowledged = $false
        }
    }

    if ($State.Ack.ContainsKey($key)) {
        $ackTime = ConvertTo-GGTime -Text ([string]$State.Ack[$key])
        if ($null -ne $ackTime -and $Table[$key].Latest -le $ackTime) {
            $Table[$key].Acknowledged = $true
        }
    }
}

function Get-GGInterruptView {
    <#
        Applies the section 10.3 ceiling. The ceiling collapses the display only:
        every interrupt remains in the returned table and remains queryable, which
        is what test 34 checks.
    #>
    [CmdletBinding()]
    [OutputType([psobject])]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Table,
        [Parameter(Mandatory = $true)][hashtable]$Config
    )

    $open = @($Table.Values | Where-Object { -not $_.Acknowledged } | Sort-Object -Property 'Latest' -Descending)
    $recent = @($open | Where-Object { $_.Latest -ge [datetime]::UtcNow.AddMinutes(-15) })

    return [pscustomobject]@{
        Open           = $open
        CeilingReached = ($recent.Count -gt $Config.CeilingPer15Min)
        RecentCount    = $recent.Count
    }
}

function Set-GGAcknowledgement {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][hashtable]$State,
        [Parameter(Mandatory = $true)][hashtable]$Table,
        [Parameter(Mandatory = $true)][string]$AlertId,
        [Parameter(Mandatory = $true)][string]$ByOperator
    )

    $match = @($Table.Values | Where-Object { $_.Key -eq $AlertId -or $_.Key -like ('*{0}*' -f $AlertId) })
    if ($match.Count -eq 0) {
        Write-Output ('no interrupt matching: {0}' -f $AlertId)
        return
    }
    if ($match.Count -gt 1) {
        Write-Output ('{0} interrupts match, be more specific:' -f $match.Count)
        foreach ($entry in $match) { Write-Output ('  {0}' -f $entry.Key) }
        return
    }

    if (-not $PSCmdlet.ShouldProcess($match[0].Key, 'acknowledge')) { return }

    $State.Ack[$match[0].Key] = [datetime]::UtcNow.ToString('o')
    $match[0].Acknowledged = $true
    Write-Output ('acknowledged by {0}: {1}' -f $ByOperator, $match[0].Key)
}

# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------

function Write-GGScreen {
    <#
        Repositions rather than clearing where the host supports it, so the
        screen does not flash on every refresh. Falls back to a plain redraw on
        a serial console or a redirected stream.
    #>
    [CmdletBinding()]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '',
        Justification = 'Section 12.5.3 requires a dependency-free terminal render over RDP and serial.')]
    param(
        # Blank lines separate the panes, so empty elements are legitimate input.
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][AllowEmptyString()][string[]]$Line,
        [Parameter()][switch]$Reposition
    )

    # Truncating to the window width is right for a terminal and wrong for a
    # pipe: piping -Feed into a search would silently drop the columns being
    # searched for.
    $redirected = $false
    try { $redirected = [System.Console]::IsOutputRedirected } catch { $redirected = $true }

    if ($redirected) {
        foreach ($text in $Line) { Write-Host $text }
        return
    }

    $width = 120
    try { $width = [System.Console]::WindowWidth - 1 } catch { $width = 120 }
    if ($width -lt 40) { $width = 120 }

    if ($Reposition) {
        try { [System.Console]::SetCursorPosition(0, 0) } catch { Clear-Host }
    }

    foreach ($text in $Line) {
        $out = $text
        if ($out.Length -gt $width) { $out = $out.Substring(0, $width) }
        Write-Host $out.PadRight($width)
    }
}

function Format-GGFleetLine {
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory = $true)][AllowNull()][AllowEmptyCollection()][psobject[]]$Row,
        [Parameter(Mandatory = $true)][hashtable]$Store
    )

    $lines = New-Object 'System.Collections.Generic.List[string]'
    $rows = @($Row | Where-Object { $null -ne $_ })
    $sourceOk = @($Store.Source.Values | Where-Object { $_ -eq 'ok' }).Count
    $sourceTotal = $Store.Source.Count

    $header = 'GroupGuard console   fleet {0}   ingest {1}/{2}   {3}' -f
        $rows.Count, $sourceOk, $sourceTotal, ([datetime]::Now.ToString('HH:mm:ss'))
    $lines.Add($header)

    if ($Store.ContainsKey('Blind') -and $Store.Blind) {
        $lines.Add('CONSOLE IS BLIND: no ingest source readable. States below are last known, not current.')
    }
    $lines.Add('')
    $lines.Add('HOST         ST     PROF       MODE     HB      DET REM FAIL REV OPEN  NOTE')

    foreach ($entry in $rows) {
        $age = '-'
        if ($null -ne $entry.AgeSeconds) { $age = Format-GGAge -Seconds $entry.AgeSeconds }
        $note = $entry.Note
        if ($entry.Skewed) { $note = ('clock skew, ' + $note).TrimEnd(', ') }

        $lines.Add(('{0,-12} {1,-6} {2,-10} {3,-8} {4,-7} {5,-3} {6,-3} {7,-4} {8,-3} {9,-5} {10}' -f
            (Get-GGTruncated $entry.Host 12),
            (Get-GGStateCode $entry.State),
            (Get-GGTruncated $entry.Profile 10),
            (Get-GGTruncated $entry.Mode 8),
            $age,
            $entry.Detected, $entry.Removed, $entry.Failed, $entry.Reverted, $entry.Open, $note))
    }

    return $lines.ToArray()
}

function Get-GGStateCode {
    <#
        Fixed-width codes rather than a substring of the state name, which would
        render DEGRADED and DRIFT indistinguishable at four characters.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        # A row can reach here before its state has been computed, and a blank
        # cell is the honest answer for that, not a failed render.
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$State
    )

    switch ($State) {
        'OK'       { return 'OK' }
        'DEGRADED' { return 'DEG' }
        'STALE'    { return 'STALE' }
        'DRIFT'    { return 'DRIFT' }
        default    { return $State }
    }
}

function Get-GGTruncated {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter()][AllowNull()][AllowEmptyString()][string]$Text,
        [Parameter(Mandatory = $true)][int]$Width
    )

    if ([string]::IsNullOrEmpty($Text)) { return '' }
    if ($Text.Length -le $Width) { return $Text }
    return $Text.Substring(0, $Width)
}

function Format-GGAge {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)][double]$Seconds
    )

    if ($Seconds -lt 60) { return ('{0}s' -f [int]$Seconds) }
    $minutes = [int]($Seconds / 60)
    $rest = [int]($Seconds % 60)
    return ('{0}m{1:00}s' -f $minutes, $rest)
}

function Format-GGFeedLine {
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory = $true)][AllowNull()][AllowEmptyCollection()][psobject[]]$Entry
    )

    $lines = New-Object 'System.Collections.Generic.List[string]'
    $lines.Add('HANDLED')
    $rows = @($Entry | Where-Object { $null -ne $_ })
    if ($rows.Count -eq 0) {
        $lines.Add('  (nothing in window)')
        return $lines.ToArray()
    }

    foreach ($record in $rows) {
        $elapsed = ''
        $raw = Get-GGField -Record $record -Name 'elapsedMs'
        if ($null -ne $raw) { $elapsed = ('{0:0.0}s' -f ([double]$raw / 1000)) }

        $lines.Add(('  {0}  {1,-8} {2,-20} + {3,-22} by {4,-22} {5,-9} {6}' -f
            $record.gg_ts.ToLocalTime().ToString('HH:mm:ss'),
            $record.host,
            [string](Get-GGField -Record $record -Name 'groupName'),
            (Get-GGShortSid ([string](Get-GGField -Record $record -Name 'memberSid'))),
            (Get-GGShortSid ([string](Get-GGField -Record $record -Name 'subjectSid'))),
            [string](Get-GGField -Record $record -Name 'result'),
            $elapsed))
    }
    return $lines.ToArray()
}

function Format-GGInterruptLine {
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory = $true)][psobject]$View
    )

    $lines = New-Object 'System.Collections.Generic.List[string]'
    $open = $View.Open

    if ($View.CeilingReached) {
        $affected = @($open | Select-Object -ExpandProperty 'Host' -Unique).Count
        $lines.Add(('NEEDS YOU   fleet under sustained attack: {0} conditions across {1} hosts in 15 min' -f
            $View.RecentCount, $affected))
        $lines.Add('            individual entries below, none dropped')
    } else {
        $lines.Add(('NEEDS YOU ({0})' -f $open.Count))
    }

    if ($open.Count -eq 0) {
        $lines.Add('  (none)')
        return $lines.ToArray()
    }

    foreach ($entry in $open) {
        $repeat = ''
        if ($entry.Count -gt 1) { $repeat = ('x{0}' -f $entry.Count) }
        $subject = ''
        if ($entry.MemberSid) { $subject = Get-GGShortSid $entry.MemberSid }
        if ($entry.GroupName) { $subject = ('{0} -> {1}' -f $subject, $entry.GroupName).Trim() }

        $lines.Add(('  {0,-8} {1,-20} {2,-38} {3,-5} {4}' -f
            (Get-GGTruncated $entry.Host 8),
            (Get-GGTruncated $entry.Class 20),
            (Get-GGTruncated $subject 38),
            $entry.Latest.ToLocalTime().ToString('HH:mm'), $repeat))
        $lines.Add(('           {0}' -f $entry.Instruction))
    }
    return $lines.ToArray()
}

function Format-GGAttackShapeLine {
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory = $true)][psobject]$Shape,
        [Parameter()][int]$WindowMinutes = 60
    )

    $lines = New-Object 'System.Collections.Generic.List[string]'
    $lines.Add(('ATTACK SHAPE   last {0} min' -f $WindowMinutes))
    $lines.Add('')
    $lines.Add('SUBJECT SID              HOSTS  ADDS  GROUPS                          FIRST   LATEST')

    foreach ($entry in $Shape.Subject) {
        $lines.Add(('{0,-24} {1,-6} {2,-5} {3,-31} {4,-7} {5}' -f
            (Get-GGShortSid $entry.SubjectSid), $entry.HostCount, $entry.Adds,
            (Get-GGTruncated $entry.Group 31),
            $entry.First.ToLocalTime().ToString('HH:mm'),
            $entry.Latest.ToLocalTime().ToString('HH:mm')))
    }

    if ($Shape.Reused.Count -gt 0) {
        $lines.Add('')
        $lines.Add('MEMBER SIDS REUSED ACROSS HOSTS')
        foreach ($entry in $Shape.Reused) {
            $lines.Add(('{0,-24} {1}' -f (Get-GGShortSid $entry.MemberSid), $entry.Host))
        }
    }
    return $lines.ToArray()
}

function Format-GGHostLine {
    <#
        Built entirely from the record stream, which is why it still renders for
        a host that is powered off.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Store,
        [Parameter(Mandatory = $true)][string]$TargetHost,
        [Parameter()][int]$Limit = 60
    )

    $lines = New-Object 'System.Collections.Generic.List[string]'
    $records = @($Store.Record | Where-Object { [string]$_.host -eq $TargetHost } | Sort-Object -Property 'gg_ts' -Descending)

    $lines.Add(('HOST {0}   {1} records in retention' -f $TargetHost, $records.Count))
    if ($records.Count -eq 0) {
        $lines.Add('no records. Either the host never reported, or ingest cannot see its inbox.')
        return $lines.ToArray()
    }

    $health = @($records | Where-Object { [int]$_.eventId -eq 9006 } | Select-Object -First 1)
    if ($health.Count -gt 0) {
        $record = $health[0]
        $lines.Add('')
        $lines.Add('COMPONENTS')
        $components = Get-GGField -Record $record -Name 'components'
        if ($null -ne $components) {
            foreach ($prop in $components.PSObject.Properties) {
                $lines.Add(('  {0,-16} {1}' -f $prop.Name, $prop.Value))
            }
        }
        $lines.Add('')
        $lines.Add(('  profile {0}   mode {1}   version {2}   config {3}   baseline {4}   queue {5}' -f
            (Get-GGField -Record $record -Name 'profile'),
            (Get-GGField -Record $record -Name 'mode'),
            (Get-GGField -Record $record -Name 'version'),
            (Get-GGShortHash ([string](Get-GGField -Record $record -Name 'configHash'))),
            (Get-GGShortHash ([string](Get-GGField -Record $record -Name 'baselineHash'))),
            (Get-GGField -Record $record -Name 'queueDepth')))
    }

    $rollback = @($records | Where-Object { $null -ne (Get-GGField -Record $_ -Name 'rollbackId') } | Select-Object -First 10)
    if ($rollback.Count -gt 0) {
        $lines.Add('')
        $lines.Add('ROLLBACK JOURNAL (latest 10)')
        foreach ($record in $rollback) {
            $lines.Add(('  {0}  id {1,-6} {2} {3}' -f
                $record.gg_ts.ToLocalTime().ToString('HH:mm:ss'),
                (Get-GGField -Record $record -Name 'rollbackId'),
                (Get-GGField -Record $record -Name 'groupName'),
                (Get-GGShortSid ([string](Get-GGField -Record $record -Name 'memberSid')))))
        }
    }

    $lines.Add('')
    $lines.Add('TIMELINE')
    foreach ($record in ($records | Select-Object -First $Limit)) {
        $lines.Add(('  {0}  {1,-5} {2,-8} {3,-20} {4,-22} {5}' -f
            $record.gg_ts.ToLocalTime().ToString('HH:mm:ss'),
            $record.eventId,
            [string](Get-GGField -Record $record -Name 'tier'),
            [string](Get-GGField -Record $record -Name 'groupName'),
            (Get-GGShortSid ([string](Get-GGField -Record $record -Name 'memberSid'))),
            [string](Get-GGField -Record $record -Name 'result')))
    }
    return $lines.ToArray()
}

function Format-GGHealthLine {
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory = $true)][AllowNull()][AllowEmptyCollection()][psobject[]]$Row,
        [Parameter(Mandatory = $true)][hashtable]$Store
    )

    $lines = New-Object 'System.Collections.Generic.List[string]'
    $rows = @($Row | Where-Object { $null -ne $_ })
    $lines.Add(('FLEET HEALTH   {0} hosts   {1}' -f $rows.Count, ([datetime]::Now.ToString('HH:mm:ss'))))
    if ($Store.ContainsKey('Blind') -and $Store.Blind) {
        $lines.Add('CONSOLE IS BLIND: no ingest source readable. Staleness below reflects the console, not the fleet.')
    }
    $lines.Add('')

    foreach ($state in @('OK', 'DEGRADED', 'STALE', 'DRIFT')) {
        $group = @($rows | Where-Object { $_.State -eq $state })
        if ($group.Count -eq 0) { continue }

        if ($state -eq 'OK') {
            $lines.Add(('OK        {0,-4} {1}' -f $group.Count, ((@($group | Select-Object -ExpandProperty 'Host')) -join ' ')))
        } else {
            $first = $true
            foreach ($entry in $group) {
                $label = ''
                $count = ''
                if ($first) {
                    $label = $state
                    $count = [string]$group.Count
                    $first = $false
                }
                $lines.Add(('{0,-9} {1,-4} {2,-8} {3}' -f $label, $count, $entry.Host, $entry.Note))
            }
        }
    }
    return $lines.ToArray()
}

# ---------------------------------------------------------------------------
# Control plane
# ---------------------------------------------------------------------------

function Test-GGVerbRequest {
    <#
        Validation order is fixed by section 12.5.5 and is the reason nothing
        reaches a remote host by accident: verb membership, then argument shape,
        then target resolution, then scope confirmation, then rate limit. The
        journal write happens after this returns and before execution.
    #>
    [CmdletBinding()]
    [OutputType([psobject])]
    param(
        [Parameter(Mandatory = $true)][string]$VerbName,
        [Parameter()][AllowNull()][string]$ArgumentValue
    )

    if ($script:AllowedVerb -notcontains $VerbName) {
        return [pscustomobject]@{ Ok = $false; Reason = ('verb not in compiled list: {0}' -f $VerbName) }
    }

    switch ($VerbName) {
        'set-profile' {
            if ($script:AllowedProfile -notcontains $ArgumentValue) {
                return [pscustomobject]@{ Ok = $false; Reason = ('profile not recognised: {0}' -f $ArgumentValue) }
            }
        }
        'set-config-key' {
            if ([string]::IsNullOrWhiteSpace($ArgumentValue) -or ($ArgumentValue -notmatch '^[A-Za-z0-9_.]+=[A-Za-z0-9_.-]+$')) {
                return [pscustomobject]@{ Ok = $false; Reason = 'set-config-key takes key=value with no other characters' }
            }
            $pair = $ArgumentValue.Split('=', 2)
            $key = $pair[0]
            $raw = $pair[1]

            if (-not $script:AllowedConfigKey.ContainsKey($key)) {
                return [pscustomobject]@{ Ok = $false; Reason = ('key not in compiled allowlist: {0}' -f $key) }
            }
            $rule = $script:AllowedConfigKey[$key]
            if ($rule.Type -eq 'int') {
                $parsed = 0
                if (-not [int]::TryParse($raw, [ref]$parsed)) {
                    return [pscustomobject]@{ Ok = $false; Reason = ('{0} takes an integer' -f $key) }
                }
                if ($parsed -lt $rule.Min -or $parsed -gt $rule.Max) {
                    return [pscustomobject]@{ Ok = $false; Reason = ('{0} out of range {1}..{2}' -f $key, $rule.Min, $rule.Max) }
                }
            } elseif ($rule.Type -eq 'bool') {
                if (@('true', 'false') -notcontains $raw.ToLowerInvariant()) {
                    return [pscustomobject]@{ Ok = $false; Reason = ('{0} takes true or false' -f $key) }
                }
            }
        }
        'rollback' {
            if ([string]::IsNullOrWhiteSpace($ArgumentValue) -or ($ArgumentValue -notmatch '^(all|[0-9]{1,9})$')) {
                return [pscustomobject]@{ Ok = $false; Reason = 'rollback takes a journal id or all' }
            }
        }
        default {
            if (-not [string]::IsNullOrWhiteSpace($ArgumentValue)) {
                return [pscustomobject]@{ Ok = $false; Reason = ('{0} takes no value' -f $VerbName) }
            }
        }
    }

    return [pscustomobject]@{ Ok = $true; Reason = '' }
}

function Resolve-GGTarget {
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory = $true)][string]$Expression,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][psobject[]]$FleetRow
    )

    $selector = $Expression.Trim().ToLowerInvariant()
    switch ($selector) {
        'all'      { return @($FleetRow | Select-Object -ExpandProperty 'Host') }
        'stale'    { return @($FleetRow | Where-Object { $_.State -eq 'STALE' }    | Select-Object -ExpandProperty 'Host') }
        'degraded' { return @($FleetRow | Where-Object { $_.State -eq 'DEGRADED' } | Select-Object -ExpandProperty 'Host') }
        'drift'    { return @($FleetRow | Where-Object { $_.State -eq 'DRIFT' }    | Select-Object -ExpandProperty 'Host') }
        'ok'       { return @($FleetRow | Where-Object { $_.State -eq 'OK' }       | Select-Object -ExpandProperty 'Host') }
        default {
            $named = @()
            foreach ($part in ($Expression -split ',')) {
                $name = $part.Trim()
                if ($name -notmatch '^[A-Za-z0-9_.-]{1,63}$') {
                    throw ('target host name rejected: {0}' -f $name)
                }
                $named += $name
            }
            return $named
        }
    }
}

function Test-GGRateLimit {
    <#
        Shared by the operator verbs and by auto-reactivation so the two cannot
        combine to hammer a host that cannot be fixed.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)][hashtable]$State,
        [Parameter(Mandatory = $true)][string]$TargetHost,
        [Parameter(Mandatory = $true)][int]$MaxPer15Min
    )

    $cutoff = [datetime]::UtcNow.AddMinutes(-15)
    $stamps = @()
    if ($State.Reactivate.ContainsKey($TargetHost)) {
        foreach ($text in @($State.Reactivate[$TargetHost])) {
            $when = ConvertTo-GGTime -Text ([string]$text)
            if ($null -ne $when -and $when -ge $cutoff) { $stamps += $when.ToString('o') }
        }
    }
    $State.Reactivate[$TargetHost] = $stamps
    return ($stamps.Count -lt $MaxPer15Min)
}

function Add-GGRateLimitStamp {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][hashtable]$State,
        [Parameter(Mandatory = $true)][string]$TargetHost
    )

    $stamps = @()
    if ($State.Reactivate.ContainsKey($TargetHost)) { $stamps = @($State.Reactivate[$TargetHost]) }
    $stamps += [datetime]::UtcNow.ToString('o')
    $State.Reactivate[$TargetHost] = $stamps
}

function Write-GGJournal {
    <#
        Hash-chained, append-only. Each entry commits to the previous digest, so
        removing or editing a line invalidates every entry after it.

        A verb whose intent could not be journaled does not execute, for the same
        reason a removal that could not be journaled does not proceed.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $true)][hashtable]$Entry
    )

    if (-not $PSCmdlet.ShouldProcess($FilePath, 'append journal entry')) { return '' }

    $previous = '0'
    if (Test-Path -LiteralPath $FilePath) {
        $tail = Get-Content -LiteralPath $FilePath -Tail 1 -ErrorAction SilentlyContinue
        if ($tail) {
            try {
                $decoded = ConvertFrom-Json -InputObject $tail -ErrorAction Stop
                if ((Get-GGPropertyName -InputObject $decoded) -contains 'hash') { $previous = [string]$decoded.hash }
            } catch {
                # An unparseable tail is itself evidence. Chain from a marker
                # rather than silently restarting the chain at zero.
                $previous = 'broken'
            }
        }
    }

    $Entry['prevHash'] = $previous
    $Entry['ts'] = [datetime]::UtcNow.ToString('o')
    $body = ConvertTo-Json -InputObject $Entry -Depth 6 -Compress

    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $digest = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($previous + $body))
        $hash = (($digest | ForEach-Object { $_.ToString('x2') }) -join '')
    } finally {
        $sha.Dispose()
    }

    $Entry['hash'] = $hash
    $parent = Split-Path -Parent $FilePath
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    Add-Content -LiteralPath $FilePath -Value (ConvertTo-Json -InputObject $Entry -Depth 6 -Compress) -Encoding UTF8
    return $hash
}

function Invoke-GGVerb {
    <#
        The remote call uses a constant script block and a typed argument list.
        No operator input is ever concatenated into a command, which is what
        makes the injection half of test 67 fail before any remote call is made.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([psobject])]
    param(
        [Parameter(Mandatory = $true)][string]$VerbName,
        [Parameter(Mandatory = $true)][string]$TargetExpression,
        [Parameter()][AllowNull()][string]$ArgumentValue,
        [Parameter(Mandatory = $true)][AllowNull()][AllowEmptyCollection()][psobject[]]$FleetRow,
        [Parameter(Mandatory = $true)][hashtable]$State,
        [Parameter(Mandatory = $true)][hashtable]$Config,
        [Parameter(Mandatory = $true)][hashtable]$Store,
        [Parameter(Mandatory = $true)][string]$JournalFile,
        [Parameter(Mandatory = $true)][string]$ByOperator,
        [Parameter()][switch]$ControlPlaneEnabled
    )

    if (-not $ControlPlaneEnabled) {
        Write-GGConsoleRecord -EventId 9104 -Tier 'noise' -Severity 'low' `
            -Message 'control plane disabled' -Store $Store
        return [pscustomobject]@{ Ok = $false; Reason = 'control plane is disabled. Pass -EnableControlPlane.'; Resolved = @(); Result = @() }
    }

    $check = Test-GGVerbRequest -VerbName $VerbName -ArgumentValue $ArgumentValue
    if (-not $check.Ok) {
        Write-GGConsoleRecord -EventId 9104 -Tier 'action' -Severity 'medium' `
            -Message $check.Reason -Store $Store
        return [pscustomobject]@{ Ok = $false; Reason = $check.Reason; Resolved = @(); Result = @() }
    }

    try {
        # Wrapped because a single-host target unrolls to a bare string on
        # return, and a string has no Count under Set-StrictMode.
        $targets = @(Resolve-GGTarget -Expression $TargetExpression -FleetRow $FleetRow)
    } catch {
        Write-GGConsoleRecord -EventId 9104 -Tier 'action' -Severity 'medium' `
            -Message $_.Exception.Message -Store $Store
        return [pscustomobject]@{ Ok = $false; Reason = $_.Exception.Message; Resolved = @(); Result = @() }
    }

    if ($targets.Count -eq 0) {
        return [pscustomobject]@{ Ok = $false; Reason = ('target resolved to no hosts: {0}' -f $TargetExpression); Resolved = @(); Result = @() }
    }

    if ($VerbName -eq 'acknowledge-alert') {
        return [pscustomobject]@{ Ok = $false; Reason = 'acknowledge-alert is console-local, use -Acknowledge'; Resolved = @(); Result = @() }
    }

    # Nothing is written to the pipeline from here on. This function returns a
    # result object, and a stray Write-Output would be captured alongside it.
    Write-Verbose ('{0} resolves to {1} host(s): {2}' -f $TargetExpression, $targets.Count, ($targets -join ' '))

    if ($targets.Count -gt 1) {
        if (-not $PSCmdlet.ShouldProcess(
                ('{0} hosts' -f $targets.Count),
                ('{0} against {1} hosts' -f $VerbName, $targets.Count))) {
            return [pscustomobject]@{ Ok = $false; Reason = 'not confirmed'; Resolved = $targets; Result = @() }
        }
    } elseif (-not $PSCmdlet.ShouldProcess($targets[0], $VerbName)) {
        return [pscustomobject]@{ Ok = $false; Reason = 'not confirmed'; Resolved = $targets; Result = @() }
    }

    $results = New-Object 'System.Collections.Generic.List[psobject]'
    foreach ($target in $targets) {
        if (-not (Test-GGRateLimit -State $State -TargetHost $target -MaxPer15Min $Config.ReactivateAttempts)) {
            $results.Add([pscustomobject]@{ Host = $target; Result = 'rate limited' })
            continue
        }

        $entry = @{
            operator = $ByOperator
            verb     = $VerbName
            target   = $target
            argument = $ArgumentValue
            result   = 'attempted'
        }
        $hash = Write-GGJournal -FilePath $JournalFile -Entry $entry
        if ([string]::IsNullOrWhiteSpace($hash)) {
            $results.Add([pscustomobject]@{ Host = $target; Result = 'not journaled, not executed' })
            continue
        }

        Add-GGRateLimitStamp -State $State -TargetHost $target
        $outcome = Invoke-GGRemoteVerb -VerbName $VerbName -TargetHost $target -ArgumentValue $ArgumentValue

        $closing = @{
            operator = $ByOperator
            verb     = $VerbName
            target   = $target
            argument = $ArgumentValue
            result   = $outcome.Result
        }
        [void](Write-GGJournal -FilePath $JournalFile -Entry $closing)

        Write-GGConsoleRecord -EventId 9103 -Tier 'handled' -Severity 'low' `
            -Message ('{0} on {1}: {2}' -f $VerbName, $target, $outcome.Result) -Store $Store -TargetHost $target

        $results.Add([pscustomobject]@{ Host = $target; Result = $outcome.Result })
    }

    return [pscustomobject]@{ Ok = $true; Reason = ''; Resolved = $targets; Result = $results.ToArray() }
}

function Invoke-GGRemoteVerb {
    <#
        Each verb maps to a fixed parameter set on the agent. The script block is
        a literal; only typed values cross into it through -ArgumentList.
    #>
    [CmdletBinding()]
    [OutputType([psobject])]
    param(
        [Parameter(Mandatory = $true)][string]$VerbName,
        [Parameter(Mandatory = $true)][string]$TargetHost,
        [Parameter()][AllowNull()][string]$ArgumentValue
    )

    $agentPath = 'C:\ProgramData\gg\GroupGuard.ps1'

    try {
        switch ($VerbName) {
            'restart-agent' {
                $block = {
                    param([string]$ScriptPath)
                    & $ScriptPath -Install -Enforce
                }
                $out = Invoke-Command -ComputerName $TargetHost -ScriptBlock $block -ArgumentList $agentPath -ErrorAction Stop
            }
            'redeploy-agent' {
                $block = {
                    param([string]$ScriptPath)
                    & $ScriptPath -Install
                }
                $out = Invoke-Command -ComputerName $TargetHost -ScriptBlock $block -ArgumentList $agentPath -ErrorAction Stop
            }
            'run-verify' {
                $block = {
                    param([string]$ScriptPath)
                    & $ScriptPath -Verify
                }
                $out = Invoke-Command -ComputerName $TargetHost -ScriptBlock $block -ArgumentList $agentPath -ErrorAction Stop
            }
            'run-baseline' {
                $block = {
                    param([string]$ScriptPath)
                    & $ScriptPath -Baseline -Force
                }
                $out = Invoke-Command -ComputerName $TargetHost -ScriptBlock $block -ArgumentList $agentPath -ErrorAction Stop
            }
            'set-profile' {
                $block = {
                    param([string]$ScriptPath, [string]$ProfileName)
                    & $ScriptPath -SetConfig ('profile=' + $ProfileName)
                }
                $out = Invoke-Command -ComputerName $TargetHost -ScriptBlock $block -ArgumentList $agentPath, $ArgumentValue -ErrorAction Stop
            }
            'set-config-key' {
                $block = {
                    param([string]$ScriptPath, [string]$Pair)
                    & $ScriptPath -SetConfig $Pair
                }
                $out = Invoke-Command -ComputerName $TargetHost -ScriptBlock $block -ArgumentList $agentPath, $ArgumentValue -ErrorAction Stop
            }
            'rollback' {
                $block = {
                    param([string]$ScriptPath, [string]$Selector)
                    if ($Selector -eq 'all') { & $ScriptPath -Rollback -All }
                    else { & $ScriptPath -Rollback -Id ([int]$Selector) }
                }
                $out = Invoke-Command -ComputerName $TargetHost -ScriptBlock $block -ArgumentList $agentPath, $ArgumentValue -ErrorAction Stop
            }
            default {
                return [pscustomobject]@{ Ok = $false; Result = 'unreachable verb branch' }
            }
        }
        return [pscustomobject]@{ Ok = $true; Result = ('ok: ' + ($out -join '; ')) }
    } catch {
        return [pscustomobject]@{ Ok = $false; Result = ('failed: ' + $_.Exception.Message) }
    }
}

function Invoke-GGAutoReactivate {
    <#
        The one place the console acts on its own. It triggers on the absence of
        records, which is the single signal an adversary with inbox write access
        cannot forge, and its outcome is bounded to putting an agent back into
        the state it was already in.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][AllowNull()][AllowEmptyCollection()][psobject[]]$FleetRow,
        [Parameter(Mandatory = $true)][hashtable]$State,
        [Parameter(Mandatory = $true)][hashtable]$Config,
        [Parameter(Mandatory = $true)][hashtable]$Store,
        [Parameter(Mandatory = $true)][string]$JournalFile,
        [Parameter(Mandatory = $true)][string]$ByOperator
    )

    foreach ($row in $FleetRow) {
        if ($row.State -ne 'STALE') { continue }
        if (-not (Test-GGRateLimit -State $State -TargetHost $row.Host -MaxPer15Min $Config.ReactivateAttempts)) { continue }

        $failed = 0
        if ($State.Reactivate.ContainsKey($row.Host)) { $failed = @($State.Reactivate[$row.Host]).Count }

        $verbName = 'restart-agent'
        if ($failed -ge $Config.EscalateAfter) { $verbName = 'redeploy-agent' }

        if (-not $PSCmdlet.ShouldProcess($row.Host, ('auto {0}' -f $verbName))) { continue }

        $entry = @{
            operator = $ByOperator
            verb     = $verbName
            target   = $row.Host
            argument = 'auto-reactivate'
            result   = 'attempted'
        }
        $hash = Write-GGJournal -FilePath $JournalFile -Entry $entry
        if ([string]::IsNullOrWhiteSpace($hash)) { continue }

        Add-GGRateLimitStamp -State $State -TargetHost $row.Host
        $outcome = Invoke-GGRemoteVerb -VerbName $verbName -TargetHost $row.Host -ArgumentValue ''

        [void](Write-GGJournal -FilePath $JournalFile -Entry @{
            operator = $ByOperator
            verb     = $verbName
            target   = $row.Host
            argument = 'auto-reactivate'
            result   = $outcome.Result
        })

        Write-GGConsoleRecord -EventId 9105 -Tier 'handled' -Severity 'medium' `
            -Message ('{0} on {1}: {2}' -f $verbName, $row.Host, $outcome.Result) -Store $Store -TargetHost $row.Host
    }
}

# ---------------------------------------------------------------------------
# HTTP read form
# ---------------------------------------------------------------------------

function Start-GGHttpListener {
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([System.Net.HttpListener])]
    param(
        [Parameter(Mandatory = $true)][string]$BindAddress,
        [Parameter(Mandatory = $true)][int]$ListenPort,
        [Parameter()][switch]$UseHttps
    )

    if ($BindAddress -ne '127.0.0.1' -and $BindAddress -ne 'localhost') {
        throw 'the read form binds loopback only. Tunnel over SSH for remote access.'
    }

    $scheme = 'http'
    if ($UseHttps) { $scheme = 'https' }

    if (-not $PSCmdlet.ShouldProcess(('{0}://{1}:{2}' -f $scheme, $BindAddress, $ListenPort), 'bind loopback read plane')) { return $null }

    $listener = New-Object System.Net.HttpListener
    $listener.Prefixes.Add(('{0}://{1}:{2}/' -f $scheme, $BindAddress, $ListenPort))

    try {
        $listener.Start()
    } catch {
        if ($UseHttps) {
            # HttpListener does not present a certificate itself: the certificate
            # is bound to the port in the HTTP.sys store, which is a one-time
            # administrative action. Say so rather than reporting a bare failure.
            throw ('https listener could not start. Bind a certificate to the port first, once, as an administrator: ' +
                'netsh http add sslcert ipport={0}:{1} certhash=<thumbprint> appid={{f6d1a5c9-0000-4000-9000-67726f757067}} ; ' +
                'underlying error: {2}' -f $BindAddress, $ListenPort, $_.Exception.Message)
        }
        throw
    }
    return $listener
}

function Invoke-GGHttpPass {
    <#
        Two routes, both read-only. No control verb is reachable here under any
        configuration, including while the control plane is enabled.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][System.Net.HttpListener]$Listener,
        [Parameter(Mandatory = $true)][AllowNull()][AllowEmptyCollection()][psobject[]]$FleetRow,
        [Parameter(Mandatory = $true)][AllowNull()][AllowEmptyCollection()][psobject[]]$FeedEntry,
        [Parameter()][switch]$Blind,
        [Parameter()][int]$BudgetSeconds = 5
    )

    # A pending accept is carried across passes rather than started and
    # abandoned each time, so a request that arrives between passes is served
    # instead of being dropped on the floor.
    #
    # The pass runs for a time budget rather than a request count. Counting
    # requests and then sleeping starves the page: three browsers polling every
    # five seconds is already more load than a fixed small count can clear, and
    # the symptom is a dashboard that intermittently stops answering during an
    # incident.
    $deadline = [datetime]::UtcNow.AddSeconds($BudgetSeconds)
    while ($Listener.IsListening -and [datetime]::UtcNow -lt $deadline) {
        if ($null -eq $script:HttpPending) {
            try {
                $script:HttpPending = $Listener.BeginGetContext($null, $null)
            } catch {
                return
            }
        }
        if (-not $script:HttpPending.AsyncWaitHandle.WaitOne(50)) { continue }

        $context = $null
        try {
            $context = $Listener.EndGetContext($script:HttpPending)
        } catch {
            $script:HttpPending = $null
            return
        }
        $script:HttpPending = $null

        # One malformed request must cost one response and nothing else. Letting
        # an exception out of here would end the console, which hands anyone who
        # can reach loopback a way to remove the fleet view with one request.
        try {
            $method = [string]$context.Request.HttpMethod
            $path = [string]$context.Request.Url.AbsolutePath
            $body = ''
            $type = 'text/html; charset=utf-8'
            $status = 200

            if (@('GET', 'HEAD') -notcontains $method) {
                # The read plane has no state-changing route, so anything other
                # than a read is refused rather than quietly answered.
                $status = 405
                $context.Response.Headers.Add('Allow', 'GET, HEAD')
            } elseif ($path -eq '/api/state') {
                $type = 'application/json; charset=utf-8'
                $body = ConvertTo-Json -InputObject @{
                    generated = [datetime]::UtcNow.ToString('o')
                    blind     = $Blind.IsPresent
                    fleet     = @($FleetRow)
                    feed      = @($FeedEntry | Select-Object -First 100)
                } -Depth 6
            } elseif ($path -eq '/') {
                $body = Get-GGHttpPage
            } else {
                # Exactly two routes exist. Everything else is refused with no
                # detail, because a 404 that describes what it looked for is a
                # map of the filesystem.
                $status = 404
            }

            $bytes = [System.Text.Encoding]::UTF8.GetBytes($body)
            $context.Response.StatusCode = $status
            $context.Response.ContentType = $type
            # A JSON body sniffed as HTML would reintroduce the injection the
            # text nodes just closed off.
            $context.Response.Headers.Add('X-Content-Type-Options', 'nosniff')
            $context.Response.Headers.Add('Referrer-Policy', 'no-referrer')
            $context.Response.Headers.Add('Cache-Control', 'no-store')
            $context.Response.ContentLength64 = $bytes.Length

            # A HEAD carries the headers and no body, by definition.
            if ($method -ne 'HEAD' -and $bytes.Length -gt 0) {
                $context.Response.OutputStream.Write($bytes, 0, $bytes.Length)
            }
        } catch {
            Write-Verbose ('http request not served: {0}' -f $_.Exception.Message)
        } finally {
            if ($null -ne $context) {
                try { $context.Response.Close() } catch { Write-Verbose 'response already closed' }
            }
        }
    }
}

function Get-GGHttpPage {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    # Every value rendered here was chosen by whoever created the account or
    # renamed the group, on a host that may already be owned. Cells are built as
    # text nodes, never as markup: an account named with a script tag must land
    # on the screen as that literal string and nothing else. The CSP is the
    # second line, not the first.
    return @'
<!doctype html>
<meta http-equiv="Content-Security-Policy"
      content="default-src 'none'; connect-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'">
<title>GroupGuard console</title>
<style>
body{font:13px/1.4 monospace;margin:1rem}
table{border-collapse:collapse;width:100%;margin-bottom:1.5rem}
th,td{text-align:left;padding:2px 8px;border-bottom:1px solid #ccc;white-space:nowrap}
#warn{color:#a00;font-weight:bold}
</style>
<div id=warn></div>
<h3>Fleet</h3><table id=f></table>
<h3>Handled</h3><table id=h></table>
<script>
function draw(id,rows,cols){
  var t=document.getElementById(id);
  while(t.firstChild){t.removeChild(t.firstChild)}
  var head=document.createElement('tr');
  cols.forEach(function(c){var th=document.createElement('th');th.textContent=c;head.appendChild(th)});
  t.appendChild(head);
  rows.forEach(function(r){
    var tr=document.createElement('tr');
    cols.forEach(function(c){
      var td=document.createElement('td');
      td.textContent=(r[c]===null||r[c]===undefined)?'':String(r[c]);
      tr.appendChild(td)
    });
    t.appendChild(tr)
  });
}
function tick(){
  fetch('/api/state').then(function(r){return r.json()}).then(function(s){
    document.getElementById('warn').textContent = s.blind ? 'CONSOLE IS BLIND: no ingest source readable. Values below are last known.' : '';
    draw('f',s.fleet,['Host','State','Profile','Mode','Detected','Removed','Failed','Open','Note']);
    draw('h',s.feed,['host','groupName','memberSid','subjectSid','result']);
  }).catch(function(){
    document.getElementById('warn').textContent='console not responding';
  });
}
tick();setInterval(tick,5000);
</script>
'@
}

# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

function Invoke-GGConsole {
    <#
        Every value the script parameters carry is passed in explicitly rather
        than inherited from the enclosing scope, so the view selected on the
        command line is the only thing that varies between runs.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string]$View,
        [Parameter(Mandatory = $true)][string]$ConfigFile,
        [Parameter(Mandatory = $true)][string]$StateFile,
        [Parameter(Mandatory = $true)][string]$JournalFile,
        [Parameter(Mandatory = $true)][string]$OperatorName,
        [Parameter()][AllowNull()][string[]]$IngestPath,
        [Parameter()][switch]$FollowMode,
        [Parameter()][AllowNull()][string]$FilterExpression,
        [Parameter()][AllowNull()][string]$TargetHostName,
        [Parameter()][AllowNull()][string]$AckId,
        [Parameter()][AllowNull()][string]$VerbName,
        [Parameter()][AllowNull()][string]$TargetExpression,
        [Parameter()][AllowNull()][string]$VerbValue,
        [Parameter()][AllowNull()][string]$ReportPath,
        [Parameter()][int]$PortNumber,
        [Parameter()][int]$HoursWindow,
        [Parameter()][AllowNull()][object]$SinceTime,
        [Parameter()][switch]$ControlPlane,
        [Parameter()][switch]$Reactivate,
        [Parameter()][switch]$Https
    )

    $config = Get-GGConsoleConfig -FilePath $ConfigFile
    if ($IngestPath) { $config.IngestPath = $IngestPath }
    if ($ControlPlane) { $config.ControlEnabled = $true }
    if ($Reactivate) { $config.ReactivateEnabled = $true }
    if ($PortNumber -gt 0) { $config.ControlPort = $PortNumber }

    $state = Import-GGConsoleState -FilePath $StateFile
    $store = Get-GGStore
    $store['Blind'] = $false

    Write-GGConsoleRecord -EventId 9101 -Tier 'noise' -Severity 'low' `
        -Message ('console started, sources: {0}' -f ($config.IngestPath -join ' ')) -Store $store

    $after = [datetime]::UtcNow.AddHours(-1 * $config.RetentionHours)
    if ($HoursWindow -gt 0) { $after = [datetime]::UtcNow.AddHours(-1 * $HoursWindow) }
    if ($null -ne $SinceTime) { $after = ([datetime]$SinceTime).ToUniversalTime() }

    $listener = $null
    if ($View -eq 'Http') {
        $listener = Start-GGHttpListener -BindAddress $config.ControlBind -ListenPort $config.ControlPort -UseHttps:$Https
        $scheme = 'http'
        if ($Https) { $scheme = 'https' }
        Write-Output ('read plane on {0}://{1}:{2}/  (control verbs are not served here)' -f
            $scheme, $config.ControlBind, $config.ControlPort)
    }

    $continue = $true
    try {
        while ($continue) {
            [void](Update-GGIngest -Store $store -State $state -Config $config -SourcePath $config.IngestPath)
            Remove-GGExpiredRecord -Store $store -RetentionHours $config.RetentionHours -Confirm:$false

            # Fleet state and interrupts are mutually dependent: the grid shows a
            # per-host open count, and STALE and DRIFT rows raise interrupts that
            # no agent can report about itself. Build the grid, derive interrupts
            # from it, then rebuild the grid with the counts.
            $fleet = @(Get-GGFleetState -Store $store -Config $config -InterruptTable @{})
            $interruptTable = Get-GGInterruptTable -Store $store -State $state -FleetRow $fleet
            $fleet = @(Get-GGFleetState -Store $store -Config $config -InterruptTable $interruptTable)
            $interruptView = Get-GGInterruptView -Table $interruptTable -Config $config

            if ($store.Discarded -gt 0 -or $store.Malformed -gt 0) {
                Write-GGConsoleRecord -EventId 9109 -Tier 'noise' -Severity 'low' `
                    -Message ('discarded {0} duplicate, {1} malformed' -f $store.Discarded, $store.Malformed) -Store $store
                $store.Discarded = 0
                $store.Malformed = 0
            }

            if ($config.ReactivateEnabled) {
                Invoke-GGAutoReactivate -FleetRow $fleet -State $state -Config $config -Store $store `
                    -JournalFile $JournalFile -ByOperator $OperatorName
            }

            switch ($View) {
                'Fleet' {
                    $lines = @()
                    $lines += Format-GGFleetLine -Row $fleet -Store $store
                    $lines += ''
                    $lines += Format-GGInterruptLine -View $interruptView
                    $lines += ''
                    $lines += Format-GGFeedLine -Entry (Get-GGFeedEntry -Store $store -After $after -Expression $FilterExpression -Limit 12)
                    Write-GGScreen -Line $lines -Reposition:$FollowMode
                }
                'Feed' {
                    $entries = Get-GGFeedEntry -Store $store -After $after -Expression $FilterExpression -Limit 200
                    Write-GGScreen -Line (Format-GGFeedLine -Entry $entries) -Reposition:$FollowMode
                }
                'Interrupts' {
                    Write-GGScreen -Line (Format-GGInterruptLine -View $interruptView) -Reposition:$FollowMode
                }
                'HostView' {
                    Write-GGScreen -Line (Format-GGHostLine -Store $store -TargetHost $TargetHostName) -Reposition:$FollowMode
                }
                'AttackShape' {
                    $shape = Get-GGAttackShape -Store $store -WindowMinutes 60
                    Write-GGScreen -Line (Format-GGAttackShapeLine -Shape $shape) -Reposition:$FollowMode
                }
                'HealthCheck' {
                    Write-GGScreen -Line (Format-GGHealthLine -Row $fleet -Store $store) -Reposition:$FollowMode
                }
                'Report' {
                    $lines = @()
                    $lines += Format-GGHealthLine -Row $fleet -Store $store
                    $lines += ''
                    $lines += Format-GGInterruptLine -View $interruptView
                    $lines += ''
                    $lines += Format-GGAttackShapeLine -Shape (Get-GGAttackShape -Store $store -WindowMinutes 720) -WindowMinutes 720
                    $lines += ''
                    $lines += Format-GGFeedLine -Entry (Get-GGFeedEntry -Store $store -After $after -Expression $FilterExpression)
                    if ($ReportPath) {
                        Set-Content -LiteralPath $ReportPath -Value $lines -Encoding UTF8
                        Write-Output ('report written: {0}' -f $ReportPath)
                    } else {
                        foreach ($text in $lines) { Write-Output $text }
                    }
                    $continue = $false
                }
                'Acknowledge' {
                    Set-GGAcknowledgement -State $state -Table $interruptTable -AlertId $AckId -ByOperator $OperatorName
                    $continue = $false
                }
                'Verb' {
                    $result = Invoke-GGVerb -VerbName $VerbName -TargetExpression $TargetExpression -ArgumentValue $VerbValue `
                        -FleetRow $fleet -State $state -Config $config -Store $store `
                        -JournalFile $JournalFile -ByOperator $OperatorName `
                        -ControlPlaneEnabled:$config.ControlEnabled
                    # A single-element list unrolls to a bare string on property
                    # access, which has no Count under Set-StrictMode.
                    $resolved = @($result.Resolved)
                    if ($resolved.Count -gt 0) {
                        Write-Output ('{0} resolves to {1} host(s): {2}' -f
                            $TargetExpression, $resolved.Count, ($resolved -join ' '))
                    }
                    if (-not $result.Ok) {
                        Write-Output ('rejected: {0}' -f $result.Reason)
                    } else {
                        foreach ($row in @($result.Result)) { Write-Output ('{0}: {1}' -f $row.Host, $row.Result) }
                    }
                    $continue = $false
                }
                'Http' {
                    # The budget is the refresh interval, so the loop spends its
                    # time answering rather than sleeping between bursts.
                    Invoke-GGHttpPass -Listener $listener -FleetRow $fleet `
                        -FeedEntry (Get-GGFeedEntry -Store $store -After $after -Limit 100) `
                        -Blind:([bool]$store.Blind) -BudgetSeconds $config.RefreshSeconds
                }
                default { $continue = $false }
            }

            Export-GGConsoleState -State $state -FilePath $StateFile -Confirm:$false

            if ($continue -and -not ($FollowMode -or $View -eq 'Http')) { $continue = $false }
            # The HTTP pass already consumed its interval serving requests.
            if ($continue -and $View -ne 'Http') { Start-Sleep -Seconds $config.RefreshSeconds }
        }
    } finally {
        if ($null -ne $listener) { $listener.Close() }
        if ($store.Source.ContainsKey('syslog') -and $store.Source['syslog'] -is [System.Net.Sockets.UdpClient]) {
            $store.Source['syslog'].Close()
        }
    }
}

# Dot-sourced by GroupGuard-Gui.ps1 to reuse the read plane. Sourcing must
# define the functions and do nothing else.
if ($MyInvocation.InvocationName -eq '.') { return }

try {
    $invocation = @{
        View         = $PSCmdlet.ParameterSetName
        ConfigFile   = $ConfigPath
        StateFile    = $StatePath
        JournalFile  = $JournalPath
        OperatorName = $Operator
        IngestPath   = $Ingest
        FollowMode   = $Follow
        ControlPlane = $EnableControlPlane
        Reactivate   = $AutoReactivate
        Https        = $UseHttps
    }

    # -Fleet, -Feed, -Interrupts, -AttackShape, -HealthCheck and -Report select a
    # parameter set by presence. Their switch values carry no further meaning.
    [void]$Fleet; [void]$Feed; [void]$Interrupts; [void]$AttackShape
    [void]$HealthCheck; [void]$Report; [void]$Http

    if ($PSBoundParameters.ContainsKey('Filter'))   { $invocation['FilterExpression'] = $Filter }
    if ($PSBoundParameters.ContainsKey('HostName')) { $invocation['TargetHostName'] = $HostName }
    if ($PSBoundParameters.ContainsKey('Acknowledge')) { $invocation['AckId'] = $Acknowledge }
    if ($PSBoundParameters.ContainsKey('Verb'))     { $invocation['VerbName'] = $Verb }
    if ($PSBoundParameters.ContainsKey('Target'))   { $invocation['TargetExpression'] = $Target }
    if ($PSBoundParameters.ContainsKey('Value'))    { $invocation['VerbValue'] = $Value }
    if ($PSBoundParameters.ContainsKey('Path'))     { $invocation['ReportPath'] = $Path }
    if ($PSBoundParameters.ContainsKey('Port'))     { $invocation['PortNumber'] = $Port }
    if ($PSBoundParameters.ContainsKey('Hours'))    { $invocation['HoursWindow'] = $Hours }
    if ($PSBoundParameters.ContainsKey('Since'))    { $invocation['SinceTime'] = $Since }

    Invoke-GGConsole @invocation
} catch {
    Write-Error ('console failed: {0}' -f $_.Exception.Message)
    exit 1
}
exit 0
