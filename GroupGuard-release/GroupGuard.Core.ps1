<#
    GroupGuard shared core. Dot-sourced by GroupGuard.ps1 (Variant A) and by
    GroupGuard-Collector.ps1 (Variant B).

    Scope is Tier 1 of section 0: enumeration by SID, the File and Inline
    allowlist providers, removal with fallbacks, safety controls, the section
    11.2 log schema across the console, file, event log and syslog sinks,
    heartbeat and health records, re-entry path checks, and reconciliation.

    Everything here is driven by SID. Group and account names are resolved for
    display only: groups can be renamed, names are localized, and on a local
    group addition the member name is frequently absent from the event entirely.
#>

Set-StrictMode -Version 2.0

$script:GGVersion = '1.0.3'
$script:GGRoot = 'C:\ProgramData\gg'
$script:GGConfigCache = $null
$script:GGConfigSource = @{}

# Section 3. Action is the default for the group; the baseline may override it.
$script:GGLocalGroup = @(
    @{ Sid = 'S-1-5-32-544'; Name = 'Administrators';          Action = 'remove' }
    @{ Sid = 'S-1-5-32-551'; Name = 'Backup Operators';        Action = 'remove' }
    @{ Sid = 'S-1-5-32-548'; Name = 'Account Operators';       Action = 'remove' }
    @{ Sid = 'S-1-5-32-549'; Name = 'Server Operators';        Action = 'remove' }
    @{ Sid = 'S-1-5-32-550'; Name = 'Print Operators';         Action = 'remove' }
    @{ Sid = 'S-1-5-32-555'; Name = 'Remote Desktop Users';    Action = 'alert'  }
    @{ Sid = 'S-1-5-32-562'; Name = 'Distributed COM Users';   Action = 'remove' }
    @{ Sid = 'S-1-5-32-580'; Name = 'Remote Management Users'; Action = 'remove' }
    @{ Sid = 'S-1-5-32-578'; Name = 'Hyper-V Administrators';  Action = 'remove' }
    @{ Sid = 'S-1-5-32-559'; Name = 'Performance Log Users';   Action = 'alert'  }
)

$script:GGDomainRid = @(
    @{ Rid = 512; Name = 'Domain Admins' }
    @{ Rid = 519; Name = 'Enterprise Admins' }
    @{ Rid = 518; Name = 'Schema Admins' }
    @{ Rid = 517; Name = 'Cert Publishers' }
    @{ Rid = 520; Name = 'Group Policy Creator Owners' }
    @{ Rid = 526; Name = 'Key Admins' }
    @{ Rid = 527; Name = 'Enterprise Key Admins' }
)

# Section 4.6. Replacing one of these yields a SYSTEM shell from the login
# screen, before any authentication, and survives every membership correction.
$script:GGAccessibilityBinary = @(
    'sethc.exe', 'utilman.exe', 'osk.exe', 'Magnify.exe',
    'Narrator.exe', 'DisplaySwitch.exe', 'AtBroker.exe'
)

$script:GGIfeoKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

function Get-GGDefaultConfig {
    <#
        Compiled defaults, matching section 12.1. The file may be partial and a
        missing or corrupt file must not prevent the tool from running.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()

    return @{
        'profile'                                       = 'staffed'
        'intervals.reconcileSeconds'                    = 20
        'intervals.watchdogSeconds'                     = 60
        'intervals.policySeconds'                       = 120
        'intervals.heartbeatSeconds'                    = 30
        'intervals.identityCheckSeconds'                = 300
        'intervals.allowlistRefreshSeconds'             = 300
        'enforcement.mode'                              = 'dryrun'
        'enforcement.unattended'                        = $false
        'enforcement.recurseDepth'                      = 3
        'enforcement.perMemberRemovalsBeforeEscalation' = 3
        'enforcement.globalBreakerPer5Min'              = 50
        'enforcement.autoRevertEnabled'                 = $false
        'enforcement.maxRevertsPerSid'                  = 1
        'protectedSids'                                 = @()
        'autoProtectServiceIdentities'                  = $true
        'reentry.enabled'                               = $true
        'reentry.ifeoEnumerateAll'                      = $true
        'reentry.remediate'                             = $true
        'sinks.console.enabled'                         = $true
        'sinks.file.enabled'                            = $true
        'sinks.file.path'                               = 'C:\ProgramData\gg\gg.log'
        'sinks.file.rotateMb'                           = 10
        'sinks.file.keep'                               = 5
        'sinks.eventlog.enabled'                        = $true
        'sinks.syslog.enabled'                          = $false
        'sinks.syslog.server'                           = ''
        'sinks.syslog.port'                             = 514
        'sinks.syslog.protocol'                         = 'tls'
        'sinks.syslog.validateCertificate'              = $true
        'sinks.dns.enabled'                             = $false
        'sinks.dns.zone'                                = ''
        'queue.path'                                    = 'C:\ProgramData\gg\queue'
        'queue.capMb'                                   = 50
        'alerting.dedupeWindowMinutes'                  = 10
        'alerting.interruptCeilingPer15Min'             = 6
    }
}

function Get-GGProfilePreset {
    <#
        Section 12.2. Twenty values is too many to tune correctly while under
        attack, so a profile sets the ones that move together. Anything set
        explicitly in the file still wins.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory = $true)][string]$Name
    )

    switch ($Name) {
        'staffed' {
            return @{
                'enforcement.mode'              = 'enforce'
                'enforcement.unattended'        = $false
                'enforcement.autoRevertEnabled' = $false
            }
        }
        'unattended' {
            return @{
                'enforcement.mode'              = 'enforce'
                'enforcement.unattended'        = $true
                'enforcement.autoRevertEnabled' = $true
            }
        }
        'conservative' {
            return @{
                'enforcement.mode'              = 'dryrun'
                'enforcement.unattended'        = $false
                'enforcement.autoRevertEnabled' = $false
            }
        }
        'aggressive' {
            return @{
                'enforcement.mode'              = 'enforce'
                'enforcement.unattended'        = $true
                'enforcement.autoRevertEnabled' = $false
            }
        }
        default { return @{} }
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

function ConvertTo-GGFlatConfig {
    <#
        Flattens the nested config JSON into dotted keys so precedence and the
        -ShowConfig source report operate on one namespace.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory = $true)][psobject]$Node,
        [Parameter()][string]$Prefix = ''
    )

    $flat = @{}
    foreach ($property in $Node.PSObject.Properties) {
        $key = $property.Name
        if ($Prefix) { $key = '{0}.{1}' -f $Prefix, $property.Name }

        # Tested by type rather than by counting properties: a nested object
        # carrying exactly one key returns its property name as a bare string,
        # which has no Count, and the whole config load would fall back to
        # compiled defaults on a warning nobody reads.
        $value = $property.Value
        $isLeaf = $true
        if ($null -ne $value -and $value -is [System.Management.Automation.PSCustomObject]) {
            $isLeaf = $false
        }

        if ($isLeaf) {
            $flat[$key] = $value
        } else {
            foreach ($pair in (ConvertTo-GGFlatConfig -Node $value -Prefix $key).GetEnumerator()) {
                $flat[$pair.Key] = $pair.Value
            }
        }
    }
    return $flat
}

function Get-GGConfig {
    <#
        Precedence is compiled defaults, then the profile preset, then the file,
        then CLI overrides. A CLI parameter always wins.

        The source of every value is retained so -ShowConfig can answer the only
        question worth asking when behaviour does not match expectation.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter()][string]$FilePath = 'C:\ProgramData\gg\groupguard.config.json',
        [Parameter()][hashtable]$Override = @{},
        [Parameter()][switch]$Refresh
    )

    if ($null -ne $script:GGConfigCache -and -not $Refresh) { return $script:GGConfigCache }

    $config = Get-GGDefaultConfig
    $source = @{}
    foreach ($key in $config.Keys) { $source[$key] = 'default' }

    $fileFlat = @{}
    if (Test-Path -LiteralPath $FilePath) {
        try {
            $parsed = ConvertFrom-Json -InputObject (Get-Content -LiteralPath $FilePath -Raw) -ErrorAction Stop
            $fileFlat = ConvertTo-GGFlatConfig -Node $parsed
        } catch {
            Write-Warning ('config unreadable, continuing on defaults: {0}' -f $_.Exception.Message)
            $fileFlat = @{}
        }
    }

    $profileName = $config['profile']
    if ($fileFlat.ContainsKey('profile')) { $profileName = [string]$fileFlat['profile'] }
    if ($Override.ContainsKey('profile')) { $profileName = [string]$Override['profile'] }

    foreach ($pair in (Get-GGProfilePreset -Name $profileName).GetEnumerator()) {
        $config[$pair.Key] = $pair.Value
        $source[$pair.Key] = ('profile:{0}' -f $profileName)
    }

    foreach ($pair in $fileFlat.GetEnumerator()) {
        $config[$pair.Key] = $pair.Value
        $source[$pair.Key] = 'file'
    }

    foreach ($pair in $Override.GetEnumerator()) {
        $config[$pair.Key] = $pair.Value
        $source[$pair.Key] = 'cli'
    }

    $config['profile'] = $profileName
    $script:GGConfigSource = $source
    $script:GGConfigCache = $config
    return $config
}

function Get-GGConfigValue {
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Config,
        [Parameter(Mandatory = $true)][string]$Key,
        [Parameter()][AllowNull()][object]$Fallback = $null
    )

    if ($Config.ContainsKey($Key)) { return $Config[$Key] }
    return $Fallback
}

function Get-GGConfigSourceTable {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()

    return $script:GGConfigSource
}

# Audit subcategories addressed by GUID, never by name. The names are localized:
# "Security Group Management" does not exist under that string on a French,
# German or Japanese host, and auditpol silently does nothing. These GUIDs are
# well-known and stable across every Windows version in scope.
$script:GGAuditSubcategory = [ordered]@{
    'Security Group Management'       = '{0CCE9237-69AE-11D9-BED3-505054503030}'
    'User Account Management'         = '{0CCE9235-69AE-11D9-BED3-505054503030}'
    'Computer Account Management'     = '{0CCE9236-69AE-11D9-BED3-505054503030}'
    'Audit Policy Change'             = '{0CCE922F-69AE-11D9-BED3-505054503030}'
    'Other Account Management Events' = '{0CCE923A-69AE-11D9-BED3-505054503030}'
}
$script:GGAuditDirectoryChanges = '{0CCE923C-69AE-11D9-BED3-505054503030}'

function Invoke-GGNative {
    <#
        Runs a native command and returns its exit code.

        This script runs with ErrorActionPreference at Stop, and under that a
        native command writing a single line to stderr through 2>&1 raises a
        terminating NativeCommandError. sc.exe stopping a stopped service, or
        net.exe adding an account that is already a member, would then abort
        whatever called them. Native tools report through their exit code, and
        that is what callers here read.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter()][AllowEmptyCollection()][string[]]$ArgumentList = @()
    )

    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & $FilePath @ArgumentList 2>&1
        [void]$output
        if ($null -eq $LASTEXITCODE) { return 0 }
        return [int]$LASTEXITCODE
    } catch {
        Write-Verbose ('{0} did not run: {1}' -f $FilePath, $_.Exception.Message)
        return -1
    } finally {
        $ErrorActionPreference = $previous
    }
}

function Enable-GGAuditSubcategory {
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)][string]$Guid
    )

    if (-not $PSCmdlet.ShouldProcess($Guid, 'enable success and failure auditing')) { return $false }
    try {
        return ((Invoke-GGNative -FilePath 'auditpol.exe' -ArgumentList @(
                    '/set', ('/subcategory:{0}' -f $Guid), '/success:enable', '/failure:enable')) -eq 0)
    } catch {
        return $false
    }
}

function Test-GGAuditSubcategory {
    <#
        Read the setting as a number, from the one auditpol output that carries
        one. The /get and /get /r forms print the inclusion setting as localized
        text -- Success in English, Reussite in French, Erfolg in German -- so
        neither a word match nor a fixed-position match survives contact with
        a non-English host. Verified on French Windows 11: the /get /r last field
        is the empty exclusion column, and the setting word sits one column left,
        localized.

        auditpol /backup writes a machine-readable CSV whose final column is a
        numeric bitmask (1 = success, 2 = failure, 3 = both, 0 = none). That
        number is identical in every locale. The row is matched by GUID, never by
        the localized subcategory name or the localized header.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)][string]$Guid,
        [Parameter()][switch]$RequireFailure
    )

    $bareGuid = $Guid.Trim('{', '}')
    $backup = Join-Path ([System.IO.Path]::GetTempPath()) ('gg-audit-' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.csv')
    try {
        [void](Invoke-GGNative -FilePath 'auditpol.exe' -ArgumentList @('/backup', ('/file:{0}' -f $backup)))
        if (-not (Test-Path -LiteralPath $backup)) { return $false }

        foreach ($line in (Get-Content -LiteralPath $backup)) {
            if ($line -notmatch [regex]::Escape($bareGuid)) { continue }
            $fields = $line -split ','
            $value = 0
            if (-not [int]::TryParse($fields[-1].Trim(), [ref]$value)) { continue }
            if ($RequireFailure) { return (($value -band 3) -eq 3) }
            return (($value -band 1) -eq 1)
        }
    } catch {
        return $false
    } finally {
        Remove-Item -LiteralPath $backup -Force -ErrorAction SilentlyContinue
    }
    return $false
}

# ---------------------------------------------------------------------------
# Identity resolution
# ---------------------------------------------------------------------------

function Resolve-GGGroupName {
    <#
        Groups are renamed and localized, so the SID is authoritative and the
        name is looked up when one is needed for an ADSI path or for display.
        A SID that no longer resolves returns an empty name rather than throwing.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)][string]$GroupSid
    )

    try {
        $sid = New-Object System.Security.Principal.SecurityIdentifier($GroupSid)
        $account = $sid.Translate([System.Security.Principal.NTAccount]).Value
        return $account.Split('\')[-1]
    } catch {
        return ''
    }
}

function Resolve-GGAccountName {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)][string]$Sid
    )

    try {
        $object = New-Object System.Security.Principal.SecurityIdentifier($Sid)
        return $object.Translate([System.Security.Principal.NTAccount]).Value
    } catch {
        return ''
    }
}

function Resolve-GGDomainSid {
    <#
        Section 3. Derived from a well-known group rather than from the machine,
        because a member server's machine SID is not the domain SID. The
        ActiveDirectory module is deliberately not required.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    if (-not $env:USERDNSDOMAIN -and -not $env:USERDOMAIN) { return '' }

    try {
        $account = New-Object System.Security.Principal.NTAccount("$env:USERDOMAIN\Domain Admins")
        $sid = $account.Translate([System.Security.Principal.SecurityIdentifier]).Value
        return ($sid -replace '-512$', '')
    } catch {
        try {
            $output = & net group "Domain Admins" /domain 2>$null
            if ($LASTEXITCODE -eq 0 -and $output) {
                $account = New-Object System.Security.Principal.NTAccount("$env:USERDOMAIN\Domain Admins")
                $sid = $account.Translate([System.Security.Principal.SecurityIdentifier]).Value
                return ($sid -replace '-512$', '')
            }
        } catch {
            return ''
        }
        return ''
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

function Get-GGEnvironmentProfile {
    <#
        What this particular Windows can and cannot do. A range hands you a mix:
        client and server, GUI and Core, domain member and workgroup, and
        whatever language the image was built in. Several cmdlets this tool
        prefers do not exist below Windows 10 and Server 2016, so each one is
        probed and the fallback that will actually be used is named.

        Nothing here changes the host. It answers one question per capability:
        will this work, and if not, what happens instead.
    #>
    [CmdletBinding()]
    [OutputType([psobject])]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWMICmdlet', '',
        Justification = 'Deliberate fallback. Get-CimInstance goes over WSMan and fails when WinRM has been stopped, which is a normal state on a contested host; Get-WmiObject goes over DCOM and still answers.')]
    param()

    $osName = 'unknown'
    $osVersion = 'unknown'
    $productType = 0
    $locale = 'unknown'
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        $osName = [string]$os.Caption
        $osVersion = [string]$os.Version
        $productType = [int]$os.ProductType
        $locale = [string]$os.OSLanguage
    } catch {
        try {
            $os = Get-WmiObject -Class Win32_OperatingSystem -ErrorAction Stop
            $osName = [string]$os.Caption
            $osVersion = [string]$os.Version
            $productType = [int]$os.ProductType
        } catch {
            Write-Verbose 'operating system not queryable'
        }
    }

    $role = 'workgroup'
    if ($productType -eq 2) { $role = 'domain controller' }
    elseif ($env:USERDNSDOMAIN) { $role = 'domain member' }

    # Server Core has no shell graphics stack, so the operator window cannot run
    # there. That is a property of the image, not a fault.
    $systemRoot = [string]$env:SystemRoot
    $hasGui = $false
    if ($systemRoot) {
        try {
            $hasGui = (Test-Path -LiteralPath (Join-Path $systemRoot 'explorer.exe'))
        } catch {
            $hasGui = $false
        }
    }

    $capability = New-Object 'System.Collections.Generic.List[psobject]'
    foreach ($probe in @(
            @{ Name = 'LocalAccounts module'; Command = 'Get-LocalUser';
               Fallback = 'ADSI WinNT enumeration, already the primary path for group members' },
            @{ Name = 'Local group removal';  Command = 'Remove-LocalGroupMember';
               Fallback = 'ADSI Remove, which also handles orphaned SIDs' },
            @{ Name = 'ScheduledTasks module'; Command = 'Get-ScheduledTask';
               Fallback = 'none: task registration and the watchdog require this module' },
            @{ Name = 'DNS client module';    Command = 'Resolve-DnsName';
               Fallback = 'ICMP beacon with the status encoded in the buffer size' },
            @{ Name = 'CIM';                  Command = 'Get-CimInstance';
               Fallback = 'Get-WmiObject' },
            @{ Name = 'File hashing';         Command = 'Get-FileHash';
               Fallback = 'none: integrity checks and the bundle require this' })) {

        $present = $null -ne (Get-Command -Name $probe.Command -ErrorAction SilentlyContinue)
        $capability.Add([pscustomobject]@{
            Name     = $probe.Name
            Command  = $probe.Command
            Present  = $present
            Fallback = $probe.Fallback
        })
    }

    # auditpol, wevtutil and secedit ship with every version in scope, but a
    # hardened image may have removed or ACL'd them.
    foreach ($binary in @('auditpol.exe', 'wevtutil.exe', 'secedit.exe', 'schtasks.exe')) {
        $present = $false
        if ($systemRoot) {
            $path = Join-Path (Join-Path $systemRoot 'System32') $binary
            $present = (Test-Path -LiteralPath $path)
        }
        $capability.Add([pscustomobject]@{
            Name     = $binary
            Command  = $binary
            Present  = $present
            Fallback = 'none'
        })
    }

    return [pscustomobject]@{
        OsName      = $osName
        OsVersion   = $osVersion
        Role        = $role
        HasGui      = $hasGui
        Locale      = $locale
        PsVersion   = $PSVersionTable.PSVersion.ToString()
        PsEdition   = [string]$PSVersionTable.PSEdition
        DomainSid   = (Resolve-GGDomainSid)
        Capability  = $capability.ToArray()
    }
}

function Get-GGMonitoredGroup {
    <#
        The local builtin set always applies. Domain groups are added only where
        a domain SID resolves, so this returns the same shape in a workgroup, on
        a member server and on a domain controller.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter()][hashtable]$Baseline = @{}
    )

    $groups = New-Object 'System.Collections.Generic.List[psobject]'

    foreach ($entry in $script:GGLocalGroup) {
        $groups.Add([pscustomobject]@{
            Sid    = $entry.Sid
            Name   = $entry.Name
            Action = $entry.Action
            Scope  = 'local'
        })
    }

    $domainSid = Resolve-GGDomainSid
    if ($domainSid) {
        foreach ($entry in $script:GGDomainRid) {
            $groups.Add([pscustomobject]@{
                Sid    = ('{0}-{1}' -f $domainSid, $entry.Rid)
                Name   = $entry.Name
                Action = 'remove'
                Scope  = 'domain'
            })
        }
    }

    # A baseline entry may override the action for a group without a code change.
    if ($Baseline.ContainsKey('groups')) {
        foreach ($group in $groups) {
            if ($Baseline['groups'].ContainsKey($group.Sid)) {
                $entry = $Baseline['groups'][$group.Sid]
                if ($entry.ContainsKey('action')) { $group.Action = [string]$entry['action'] }
            }
        }
    }

    return $groups.ToArray()
}

# ---------------------------------------------------------------------------
# Group enumeration
# ---------------------------------------------------------------------------

function Get-GGMemberSid {
    <#
        Extracts a SID from a WinNT member object. A member whose account no
        longer exists has no readable objectSid, and its ADsPath carries the raw
        SID instead; that case is the whole reason enumeration cannot be driven
        from names.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)][object]$Member
    )

    try {
        $bytes = $Member.GetType().InvokeMember('objectSid', 'GetProperty', $null, $Member, $null)
        if ($null -ne $bytes) {
            return (New-Object System.Security.Principal.SecurityIdentifier($bytes, 0)).Value
        }
    } catch {
        Write-Verbose 'objectSid unreadable, falling back to the ADsPath form'
    }

    try {
        $path = $Member.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $Member, $null)
        $leaf = ([string]$path).Split('/')[-1]
        if ($leaf -match '^S-1-') { return $leaf }
    } catch {
        return ''
    }
    return ''
}

function Get-GGGroupMember {
    <#
        Enumerates a group's members by SID, recursive to Depth. A nested group
        is returned as a member in its own right and is also descended into,
        because both facts matter: the nesting is the violation, and what it
        contains is the exposure.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory = $true)][string]$GroupSid,
        [Parameter()][int]$Depth = 3,
        [Parameter()][AllowNull()][System.Collections.Generic.HashSet[string]]$Visited = $null
    )

    if ($null -eq $Visited) { $Visited = New-Object 'System.Collections.Generic.HashSet[string]' }
    if (-not $Visited.Add($GroupSid)) { return @() }
    if ($Depth -lt 0) { return @() }

    $name = Resolve-GGGroupName -GroupSid $GroupSid
    if (-not $name) { return @() }

    $members = New-Object 'System.Collections.Generic.List[psobject]'
    try {
        $group = [ADSI]("WinNT://./{0},group" -f $name)
        $raw = $group.PSBase.Invoke('Members')
    } catch {
        Write-Verbose ('group not enumerable locally: {0} ({1})' -f $GroupSid, $name)
        return @()
    }

    foreach ($member in $raw) {
        $sid = Get-GGMemberSid -Member $member
        if (-not $sid) { continue }

        $class = ''
        try {
            $class = [string]$member.GetType().InvokeMember('Class', 'GetProperty', $null, $member, $null)
        } catch {
            $class = ''
        }

        $members.Add([pscustomobject]@{
            Sid       = $sid
            Name      = Resolve-GGAccountName -Sid $sid
            Class     = $class
            GroupSid  = $GroupSid
            Nested    = $false
        })

        if ($class -eq 'Group' -and $Depth -gt 0) {
            foreach ($inner in (Get-GGGroupMember -GroupSid $sid -Depth ($Depth - 1) -Visited $Visited)) {
                $members.Add([pscustomobject]@{
                    Sid      = $inner.Sid
                    Name     = $inner.Name
                    Class    = $inner.Class
                    GroupSid = $GroupSid
                    Nested   = $true
                })
            }
        }
    }

    return $members.ToArray()
}

# ---------------------------------------------------------------------------
# Allowlist
# ---------------------------------------------------------------------------

function Import-GGBaseline {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter()][string]$FilePath = 'C:\ProgramData\gg\baseline.json'
    )

    $baseline = @{ version = 1; groups = @{}; defaults = @{ action = 'remove'; recurseDepth = 3 } }
    if (-not (Test-Path -LiteralPath $FilePath)) { return $baseline }

    try {
        $parsed = ConvertFrom-Json -InputObject (Get-Content -LiteralPath $FilePath -Raw) -ErrorAction Stop
        $groups = @{}
        if ((Get-GGPropertyName -InputObject $parsed) -contains 'groups') {
            foreach ($property in $parsed.groups.PSObject.Properties) {
                $entry = @{ allowed = @(); name = ''; action = '' }
                $value = $property.Value
                if ((Get-GGPropertyName -InputObject $value) -contains 'allowed') { $entry['allowed'] = @($value.allowed) }
                if ((Get-GGPropertyName -InputObject $value) -contains 'name')    { $entry['name'] = [string]$value.name }
                if ((Get-GGPropertyName -InputObject $value) -contains 'action')  { $entry['action'] = [string]$value.action }
                $groups[$property.Name] = $entry
            }
        }
        $baseline['groups'] = $groups
        if ((Get-GGPropertyName -InputObject $parsed) -contains 'host') { $baseline['host'] = [string]$parsed.host }
    } catch {
        Write-Warning ('baseline unreadable: {0}' -f $_.Exception.Message)
    }
    return $baseline
}

function Resolve-GGAllowlist {
    <#
        Section 5, Tier 1 chain: Inline then File, merged as a union. The two
        failure modes that must never happen are failing open into unrestricted
        removal and failing into removing everything, so an unreadable provider
        yields no allowed set and the caller drops the group to alert-only
        rather than treating the empty set as authoritative.
    #>
    [CmdletBinding()]
    [OutputType([psobject])]
    param(
        [Parameter(Mandatory = $true)][string]$GroupSid,
        [Parameter()][hashtable]$Baseline = @{},
        [Parameter()][string[]]$InlineSid = @()
    )

    $allowed = New-Object 'System.Collections.Generic.HashSet[string]'
    $resolved = $false

    foreach ($sid in $InlineSid) {
        if ($sid) { [void]$allowed.Add($sid); $resolved = $true }
    }

    if ($Baseline.ContainsKey('groups')) {
        if ($Baseline['groups'].ContainsKey($GroupSid)) {
            foreach ($sid in $Baseline['groups'][$GroupSid]['allowed']) {
                if ($sid) { [void]$allowed.Add([string]$sid) }
            }
            $resolved = $true
        }
    }

    return [pscustomobject]@{
        GroupSid = $GroupSid
        Allowed  = $allowed
        Resolved = $resolved
    }
}

function Test-GGViolation {
    <#
        Compares live membership to the allowlist. Reads state rather than
        replaying events, which is what catches a change made through the SAM or
        the registry, and what survives the Security log being cleared.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory = $true)][string]$GroupSid,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][psobject[]]$Member,
        [Parameter(Mandatory = $true)][psobject]$Allowlist
    )

    if (-not $Allowlist.Resolved) { return @() }

    $violation = New-Object 'System.Collections.Generic.List[psobject]'
    foreach ($entry in $Member) {
        if ($Allowlist.Allowed.Contains($entry.Sid)) { continue }
        $violation.Add([pscustomobject]@{
            GroupSid  = $GroupSid
            MemberSid = $entry.Sid
            Name      = $entry.Name
            Class     = $entry.Class
            Nested    = $entry.Nested
        })
    }
    return $violation.ToArray()
}

# ---------------------------------------------------------------------------
# Protected identities
# ---------------------------------------------------------------------------

function Get-GGServiceIdentitySid {
    <#
        Section 9.3. Enumerating what the host actually runs as removes most of
        the realistic ways to break a scored service, without needing to know
        which service is scored. This is the cheap substitute for the closed-loop
        probe and auto-revert machinery, and is worth more than that machinery
        if that machinery is untested.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param()

    $found = New-Object 'System.Collections.Generic.HashSet[string]'
    $names = New-Object 'System.Collections.Generic.HashSet[string]'

    try {
        foreach ($service in (Get-CimInstance -ClassName Win32_Service -ErrorAction Stop)) {
            if ($service.StartName) { [void]$names.Add([string]$service.StartName) }
        }
    } catch {
        Write-Verbose 'Win32_Service not queryable'
    }

    try {
        foreach ($task in (Get-ScheduledTask -ErrorAction Stop)) {
            if ($task.Principal -and $task.Principal.UserId) {
                [void]$names.Add([string]$task.Principal.UserId)
            }
        }
    } catch {
        Write-Verbose 'scheduled task principals not enumerable'
    }

    foreach ($name in $names) {
        $candidate = $name
        if ($candidate -match '^\.\\') { $candidate = $candidate -replace '^\.\\', ("$env:COMPUTERNAME\") }
        try {
            $account = New-Object System.Security.Principal.NTAccount($candidate)
            [void]$found.Add($account.Translate([System.Security.Principal.SecurityIdentifier]).Value)
        } catch {
            continue
        }
    }

    return @($found)
}

function Get-GGProtectedSid {
    <#
        Section 6.6b, corrected semantics. Protection means the account is never
        disabled, never deleted, and never removed from a group it held at
        baseline capture. It does not mean the account may be added anywhere
        freely: the earlier reading handed an adversary a one-step bypass.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Config,
        [Parameter()][string[]]$Additional = @()
    )

    $protected = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($wellKnown in @('S-1-5-18', 'S-1-5-19', 'S-1-5-20')) { [void]$protected.Add($wellKnown) }

    # RID 500 is the built-in administrator of this machine, whatever it is named.
    try {
        $machine = (New-Object System.Security.Principal.NTAccount("$env:COMPUTERNAME\$env:COMPUTERNAME$")).Translate(
            [System.Security.Principal.SecurityIdentifier]).AccountDomainSid
        if ($null -ne $machine) { [void]$protected.Add(('{0}-500' -f $machine.Value)) }
    } catch {
        try {
            $admin = Get-LocalUser -ErrorAction Stop | Where-Object { $_.SID.Value -match '-500$' }
            foreach ($account in $admin) { [void]$protected.Add($account.SID.Value) }
        } catch {
            Write-Verbose 'RID 500 not resolvable on this host'
        }
    }

    foreach ($sid in (Get-GGConfigValue -Config $Config -Key 'protectedSids' -Fallback @())) {
        if ($sid) { [void]$protected.Add([string]$sid) }
    }
    foreach ($sid in $Additional) {
        if ($sid) { [void]$protected.Add([string]$sid) }
    }

    if ([bool](Get-GGConfigValue -Config $Config -Key 'autoProtectServiceIdentities' -Fallback $true)) {
        foreach ($sid in (Get-GGServiceIdentitySid)) { [void]$protected.Add($sid) }
    }

    return @($protected)
}

# ---------------------------------------------------------------------------
# Running identity and least privilege
# ---------------------------------------------------------------------------

function Get-GGIdentitySid {
    <#
        The SID this process is actually running as. Section 15 requires the
        tool to ignore the group changes it makes itself, and that filter cannot
        be a constant: the moment the agent runs as a dedicated service account
        rather than as SYSTEM, a hardcoded S-1-5-18 stops matching and the tool
        starts reprocessing its own removals as hostile activity.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    try {
        return ([System.Security.Principal.WindowsIdentity]::GetCurrent()).User.Value
    } catch {
        return ''
    }
}

function Get-GGSelfSid {
    <#
        Every SID whose group changes are ours. The running identity always, and
        SYSTEM as well when the task principal is SYSTEM, so a mixed deployment
        during a migration does not produce a burst of false detections.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter()][AllowEmptyCollection()][string[]]$Additional = @()
    )

    $self = New-Object 'System.Collections.Generic.HashSet[string]'
    $running = Get-GGIdentitySid
    if ($running) { [void]$self.Add($running) }
    if ($running -eq 'S-1-5-18' -or -not $running) { [void]$self.Add('S-1-5-18') }
    foreach ($sid in $Additional) {
        if ($sid) { [void]$self.Add($sid) }
    }
    return @($self)
}

function Get-GGHeldPrivilege {
    [CmdletBinding()]
    [OutputType([object[]])]
    param()

    $held = New-Object 'System.Collections.Generic.List[string]'
    try {
        foreach ($line in (& whoami /priv 2>$null)) {
            if ($line -match '^(Se[A-Za-z]+)\s') { $held.Add($Matches[1]) }
        }
    } catch {
        Write-Verbose 'privilege list not readable'
    }
    return $held.ToArray()
}

function Test-GGGroupMembership {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)][string]$GroupSid
    )

    try {
        $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        foreach ($group in $identity.Groups) {
            if ($group.Value -eq $GroupSid) { return $true }
            # Domain groups are matched on RID because the domain SID is not
            # known at authoring time.
            if ($GroupSid -match '^-[0-9]+$' -and $group.Value.EndsWith($GroupSid)) { return $true }
        }
    } catch {
        return $false
    }
    return $false
}

function Test-GGPrivilege {
    <#
        Reports what the running account holds against what the role needs, in
        both directions. Missing rights are the obvious half. Excess rights are
        the half that matters against an adversary: a console that happens to run
        as Domain Admin needs none of it and loses everything if it is taken, and
        the only way anyone notices before that happens is a check that says so.
    #>
    [CmdletBinding()]
    [OutputType([psobject])]
    param(
        [Parameter(Mandatory = $true)][ValidateSet('Agent', 'Collector', 'Console')][string]$Role
    )

    $identity = ''
    $sid = Get-GGIdentitySid
    try {
        $identity = ([System.Security.Principal.WindowsIdentity]::GetCurrent()).Name
    } catch {
        $identity = 'unknown'
    }

    $held = Get-GGHeldPrivilege
    $isLocalAdmin = Test-GGGroupMembership -GroupSid 'S-1-5-32-544'
    $isLogReader = Test-GGGroupMembership -GroupSid 'S-1-5-32-573'
    $isDomainAdmin = Test-GGGroupMembership -GroupSid '-512'
    $isEnterpriseAdmin = Test-GGGroupMembership -GroupSid '-519'

    $missing = New-Object 'System.Collections.Generic.List[string]'
    $excess = New-Object 'System.Collections.Generic.List[string]'
    $required = New-Object 'System.Collections.Generic.List[string]'

    switch ($Role) {
        'Agent' {
            # Modifying local group membership, scheduled tasks and the IFEO key
            # all require local administrator. There is no finer-grained Windows
            # right for "manage local group membership", so this is the floor and
            # not a shortcut.
            $required.Add('local Administrators membership')
            $required.Add('SeSecurityPrivilege for auditpol and the Security log')
            if (-not $isLocalAdmin) { $missing.Add('local Administrators membership') }
            if ($held -notcontains 'SeSecurityPrivilege') { $missing.Add('SeSecurityPrivilege') }
            if ($isDomainAdmin) { $excess.Add('Domain Admins: the agent acts only on its own host') }
            if ($isEnterpriseAdmin) { $excess.Add('Enterprise Admins: never required by any component') }
        }
        'Collector' {
            $required.Add('read access to the ForwardedEvents log')
            if (-not ($isLogReader -or $isLocalAdmin)) { $missing.Add('Event Log Readers membership on this collector') }
            if ($isDomainAdmin) {
                $excess.Add('Domain Admins: section 8 requires a delegated account, and this credential reaches every source host')
            }
            if ($isEnterpriseAdmin) { $excess.Add('Enterprise Admins: never required by any component') }
        }
        'Console' {
            # The read plane consumes pushed telemetry. It needs no privilege at
            # all, and holding any is a liability rather than a capability.
            $required.Add('read access to the ingest path, and nothing else')
            if ($isLocalAdmin) { $excess.Add('local Administrators: the read plane needs no privilege') }
            if ($isDomainAdmin) { $excess.Add('Domain Admins: the read plane needs no privilege') }
            if ($isEnterpriseAdmin) { $excess.Add('Enterprise Admins: never required by any component') }
        }
    }

    return [pscustomobject]@{
        Role      = $Role
        Identity  = $identity
        Sid       = $sid
        Required  = $required.ToArray()
        Missing   = $missing.ToArray()
        Excess    = $excess.ToArray()
        Ok        = ($missing.Count -eq 0)
    }
}

# ---------------------------------------------------------------------------
# Runtime state
# ---------------------------------------------------------------------------

function Get-GGStatePath {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)][string]$Name
    )

    $directory = Join-Path $script:GGRoot 'state'
    if (-not (Test-Path -LiteralPath $directory)) {
        New-Item -ItemType Directory -Path $directory -Force | Out-Null
    }
    return (Join-Path $directory $Name)
}

function Get-GGRuntimeState {
    <#
        Rate-limit counters, the breaker window and the heartbeat sequence have
        to survive between task runs, because each run is a separate short-lived
        process. Losing this file resets the counters and nothing else.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()

    $path = Get-GGStatePath -Name 'runtime.json'
    $state = @{ Removal = @(); Sequence = 0; Reverted = @{} }

    if (Test-Path -LiteralPath $path) {
        try {
            $parsed = ConvertFrom-Json -InputObject (Get-Content -LiteralPath $path -Raw) -ErrorAction Stop
            if ((Get-GGPropertyName -InputObject $parsed) -contains 'Removal')  { $state['Removal'] = @($parsed.Removal) }
            if ((Get-GGPropertyName -InputObject $parsed) -contains 'Sequence') { $state['Sequence'] = [int]$parsed.Sequence }
            if ((Get-GGPropertyName -InputObject $parsed) -contains 'Reverted') {
                $table = @{}
                foreach ($property in $parsed.Reverted.PSObject.Properties) { $table[$property.Name] = $property.Value }
                $state['Reverted'] = $table
            }
        } catch {
            Write-Verbose 'runtime state unreadable, starting counters clean'
        }
    }
    return $state
}

function Set-GGRuntimeState {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][hashtable]$State
    )

    $path = Get-GGStatePath -Name 'runtime.json'
    if (-not $PSCmdlet.ShouldProcess($path, 'write runtime state')) { return }

    try {
        $cutoff = [datetime]::UtcNow.AddMinutes(-15).ToString('o')
        $State['Removal'] = @($State['Removal'] | Where-Object { [string]$_.ts -ge $cutoff })
        Set-Content -LiteralPath $path -Value (ConvertTo-Json -InputObject $State -Depth 6 -Compress) -Encoding UTF8
    } catch {
        Write-Warning ('could not persist runtime state: {0}' -f $_.Exception.Message)
    }
}

# ---------------------------------------------------------------------------
# Safety controls
# ---------------------------------------------------------------------------

function Test-GGSafety {
    <#
        Section 9. Evaluated before every removal. A failed control downgrades
        the action to alert-only rather than blocking it silently.

        The global breaker is deliberately set high and deliberately does not
        disable enforcement: a low breaker is an attack surface, because flooding
        a monitored group with disposable SIDs would otherwise switch off
        protection of the group the adversary actually cares about.
    #>
    [CmdletBinding()]
    [OutputType([psobject])]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Config,
        [Parameter(Mandatory = $true)][string]$GroupSid,
        [Parameter(Mandatory = $true)][string]$MemberSid,
        [Parameter(Mandatory = $true)][string]$GroupAction,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$ProtectedSid,
        [Parameter(Mandatory = $true)][hashtable]$Baseline,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][psobject[]]$CurrentMember,
        [Parameter(Mandatory = $true)][psobject]$Allowlist,
        [Parameter(Mandatory = $true)][hashtable]$RuntimeState
    )

    $result = [pscustomobject]@{
        Allowed  = $true
        Reason   = ''
        Escalate = $false
        Severity = 'medium'
    }

    if ($ProtectedSid -contains $MemberSid) {
        # Held at baseline means the account legitimately belongs here and
        # removing it could break what it serves. Not held at baseline means the
        # membership is new, so removing it cannot break anything that was
        # working before.
        $heldAtBaseline = $false
        if ($Baseline.ContainsKey('groups') -and $Baseline['groups'].ContainsKey($GroupSid)) {
            if ($Baseline['groups'][$GroupSid]['allowed'] -contains $MemberSid) { $heldAtBaseline = $true }
        }
        if ($heldAtBaseline) {
            $result.Allowed = $false
            $result.Reason = 'protected SID held at baseline'
            return $result
        }
        $result.Escalate = $true
        $result.Severity = 'high'
        $result.Reason = 'protected SID in a group it did not hold at baseline'
    }

    if ($GroupAction -ne 'remove') {
        $result.Allowed = $false
        $result.Reason = ('group action is {0}' -f $GroupAction)
        return $result
    }

    if (-not $Allowlist.Resolved) {
        $result.Allowed = $false
        $result.Reason = 'allowlist unresolved, refusing to act on an empty set'
        return $result
    }

    # Never empty a group the tool is responsible for keeping populated.
    $remaining = 0
    foreach ($entry in $CurrentMember) {
        if ($entry.Sid -eq $MemberSid) { continue }
        if ($Allowlist.Allowed.Contains($entry.Sid)) { $remaining++ }
    }
    if ($remaining -eq 0 -and $Allowlist.Allowed.Count -gt 0) {
        $result.Allowed = $false
        $result.Reason = 'removal would leave the group with no allowed member'
        $result.Severity = 'high'
        return $result
    }

    $window = [datetime]::UtcNow.AddMinutes(-5).ToString('o')
    $recent = @($RuntimeState['Removal'] | Where-Object { [string]$_.ts -ge $window })

    $perMember = @($recent | Where-Object { $_.group -eq $GroupSid -and $_.member -eq $MemberSid }).Count
    $threshold = [int](Get-GGConfigValue -Config $Config -Key 'enforcement.perMemberRemovalsBeforeEscalation' -Fallback 3)
    if ($perMember -ge $threshold) {
        # Keep removing. A re-add loop is a reason to identify the account
        # driving it, not a reason to stop removing.
        $result.Escalate = $true
        $result.Severity = 'high'
        $result.Reason = ('re-add loop, {0} removals of this member in 5 minutes' -f $perMember)
    }

    $breaker = [int](Get-GGConfigValue -Config $Config -Key 'enforcement.globalBreakerPer5Min' -Fallback 50)
    if ($recent.Count -ge $breaker -and $GroupAction -ne 'remove') {
        $result.Allowed = $false
        $result.Reason = 'global breaker engaged, alert-action groups suspended'
        $result.Severity = 'high'
    }

    return $result
}

# ---------------------------------------------------------------------------
# Rollback journal (section 9.2)
# ---------------------------------------------------------------------------

function Get-GGJournalPath {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    return (Join-Path $script:GGRoot 'rollback.jsonl')
}

function Get-GGJournalHash {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)][string]$Previous,
        [Parameter(Mandatory = $true)][string]$Body
    )

    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $digest = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Previous + $Body))
        return (($digest | ForEach-Object { $_.ToString('x2') }) -join '')
    } finally {
        $sha.Dispose()
    }
}

function Write-GGRollbackRecord {
    <#
        Section 9.1: the rollback record is written before the removal, not
        after. A removal that could not be journaled must not proceed, because a
        removal nobody can undo is exactly the action that turns a false positive
        into a lost night.

        Append-only and hash-chained: each record commits to the previous
        record's hash, so deleting or editing any line breaks every line after
        it and -Verify can prove the chain intact. Returns the new id, or -1 if
        the record could not be persisted.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([int])]
    param(
        [Parameter(Mandatory = $true)][string]$GroupSid,
        [Parameter(Mandatory = $true)][string]$GroupName,
        [Parameter(Mandatory = $true)][string]$MemberSid,
        [Parameter()][string]$MemberName = '',
        [Parameter()][string]$Confidence = 'medium',
        [Parameter()][int]$SourceEventId = 0
    )

    $path = Get-GGJournalPath
    if (-not $PSCmdlet.ShouldProcess($path, 'append rollback record')) { return -1 }

    try {
        $directory = Split-Path -Parent $path
        if ($directory -and -not (Test-Path -LiteralPath $directory)) {
            New-Item -ItemType Directory -Path $directory -Force | Out-Null
        }

        $previousHash = '0'
        $nextId = 1
        if (Test-Path -LiteralPath $path) {
            $tail = Get-Content -LiteralPath $path -Tail 1 -ErrorAction SilentlyContinue
            if ($tail) {
                try {
                    $decoded = ConvertFrom-Json -InputObject $tail -ErrorAction Stop
                    if ((Get-GGPropertyName -InputObject $decoded) -contains 'hash') { $previousHash = [string]$decoded.hash }
                    if ((Get-GGPropertyName -InputObject $decoded) -contains 'id') { $nextId = [int]$decoded.id + 1 }
                } catch {
                    # A tail that does not parse is itself evidence of tampering.
                    # Chain from a marker rather than silently restarting at zero.
                    $previousHash = 'broken'
                }
            }
        }

        $record = [ordered]@{
            id            = $nextId
            ts            = [datetime]::UtcNow.ToString('o')
            host          = $env:COMPUTERNAME
            groupSid      = $GroupSid
            groupName     = $GroupName
            memberSid     = $MemberSid
            memberName    = $MemberName
            confidence    = $Confidence
            sourceEventId = $SourceEventId
            action        = 'remove'
            prevHash      = $previousHash
        }
        $body = ConvertTo-Json -InputObject $record -Depth 6 -Compress
        $record['hash'] = Get-GGJournalHash -Previous $previousHash -Body $body

        Add-Content -LiteralPath $path -Value (ConvertTo-Json -InputObject $record -Depth 6 -Compress) -Encoding UTF8
        return $nextId
    } catch {
        Write-Warning ('rollback record not written: {0}' -f $_.Exception.Message)
        return -1
    }
}

function Test-GGJournalChain {
    <#
        Recompute the chain and report the first id where it breaks. A break
        means a line was edited or removed after it was written.
    #>
    [CmdletBinding()]
    [OutputType([psobject])]
    param(
        [Parameter()][string]$FilePath = ''
    )

    if (-not $FilePath) { $FilePath = Get-GGJournalPath }
    if (-not (Test-Path -LiteralPath $FilePath)) {
        return [pscustomobject]@{ Intact = $true; Count = 0; BrokenAt = 0 }
    }

    $previousHash = '0'
    $count = 0
    foreach ($line in (Get-Content -LiteralPath $FilePath)) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        $record = $null
        try {
            $record = ConvertFrom-Json -InputObject $line -ErrorAction Stop
        } catch {
            return [pscustomobject]@{ Intact = $false; Count = $count; BrokenAt = ($count + 1) }
        }
        $count++

        $stored = [string]$record.hash
        $storedPrev = [string]$record.prevHash
        $rebuilt = [ordered]@{}
        foreach ($name in @('id', 'ts', 'host', 'groupSid', 'groupName', 'memberSid', 'memberName', 'confidence', 'sourceEventId', 'action', 'prevHash')) {
            if ((Get-GGPropertyName -InputObject $record) -contains $name) { $rebuilt[$name] = $record.$name }
        }
        $body = ConvertTo-Json -InputObject $rebuilt -Depth 6 -Compress
        $expected = Get-GGJournalHash -Previous $storedPrev -Body $body

        if ($storedPrev -ne $previousHash -or $stored -ne $expected) {
            return [pscustomobject]@{ Intact = $false; Count = $count; BrokenAt = [int]$record.id }
        }
        $previousHash = $stored
    }
    return [pscustomobject]@{ Intact = $true; Count = $count; BrokenAt = 0 }
}

function Invoke-GGRollback {
    <#
        Section 9.2. Replays journal records in reverse, re-adding each removed
        member to the group it was taken from. Reversibility is what permits
        aggression: a removal that can be undone in fifteen seconds at 8am does
        not need to be hesitant at 2am.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([psobject])]
    param(
        [Parameter()][AllowNull()][object]$Since = $null,
        [Parameter()][int]$Id = 0,
        [Parameter()][switch]$All
    )

    $path = Get-GGJournalPath
    if (-not (Test-Path -LiteralPath $path)) {
        return [pscustomobject]@{ Restored = 0; Failed = 0; Records = @() }
    }

    $chain = Test-GGJournalChain -FilePath $path
    if (-not $chain.Intact) {
        Write-Warning ('rollback journal chain broken at id {0}; refusing to replay a tampered journal' -f $chain.BrokenAt)
        return [pscustomobject]@{ Restored = 0; Failed = 0; Records = @(); Tampered = $true }
    }

    $records = New-Object 'System.Collections.Generic.List[psobject]'
    foreach ($line in (Get-Content -LiteralPath $path)) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        try {
            $records.Add((ConvertFrom-Json -InputObject $line -ErrorAction Stop))
        } catch {
            continue
        }
    }

    $sinceUtc = $null
    if ($null -ne $Since) {
        try { $sinceUtc = ([datetime]$Since).ToUniversalTime() } catch { $sinceUtc = $null }
    }

    $restored = 0
    $failed = 0
    $acted = New-Object 'System.Collections.Generic.List[psobject]'

    # Reverse order: the most recent removal is undone first.
    for ($index = $records.Count - 1; $index -ge 0; $index--) {
        $record = $records[$index]
        if (-not $All) {
            if ($Id -gt 0 -and [int]$record.id -ne $Id) { continue }
            if ($null -ne $sinceUtc -and ([datetime]$record.ts).ToUniversalTime() -lt $sinceUtc) { continue }
            if ($Id -eq 0 -and $null -eq $sinceUtc) { continue }
        }

        # Resolve the localized group name from the SID for the actual operation.
        # The journal stores the English display name, which does not exist as a
        # group on a non-English host: on French Windows the group is
        # "Administrateurs", not the stored "Administrators".
        $memberSid = [string]$record.memberSid
        $groupName = Resolve-GGGroupName -GroupSid ([string]$record.groupSid)
        if (-not $groupName) {
            $failed++
            $acted.Add([pscustomobject]@{ Id = $record.id; MemberSid = $memberSid; Group = [string]$record.groupSid; Result = 'group SID does not resolve on this host' })
            continue
        }

        if (-not $PSCmdlet.ShouldProcess(('{0} into {1}' -f $memberSid, $groupName), 'restore member')) { continue }

        try {
            Add-LocalGroupMember -Group $groupName -Member $memberSid -ErrorAction Stop
            $restored++
            $acted.Add([pscustomobject]@{ Id = $record.id; MemberSid = $memberSid; Group = $groupName; Result = 'restored' })
        } catch {
            $first = $_.Exception.Message
            try {
                $group = [ADSI]("WinNT://./{0},group" -f $groupName)
                $group.Add(("WinNT://{0}" -f $memberSid))
                $restored++
                $acted.Add([pscustomobject]@{ Id = $record.id; MemberSid = $memberSid; Group = $groupName; Result = 'restored via ADSI' })
            } catch {
                $failed++
                $acted.Add([pscustomobject]@{ Id = $record.id; MemberSid = $memberSid; Group = $groupName; Result = ('failed: {0}; {1}' -f $first, $_.Exception.Message) })
            }
        }
    }

    return [pscustomobject]@{ Restored = $restored; Failed = $failed; Records = $acted.ToArray() }
}

# ---------------------------------------------------------------------------
# Removal
# ---------------------------------------------------------------------------

function Remove-GGMember {
    <#
        Section 15. Remove-LocalGroupMember fails on orphaned SIDs in some
        builds, and net localgroup fails outright on non-English Windows, so the
        localized group name is resolved from the SID first and the ADSI path is
        the fallback that works when the account behind the SID no longer exists.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([psobject])]
    param(
        [Parameter(Mandatory = $true)][string]$GroupSid,
        [Parameter(Mandatory = $true)][string]$MemberSid
    )

    $groupName = Resolve-GGGroupName -GroupSid $GroupSid
    if (-not $groupName) {
        return [pscustomobject]@{ Ok = $false; Method = 'none'; Detail = 'group SID does not resolve on this host' }
    }

    if (-not $PSCmdlet.ShouldProcess(('{0} from {1}' -f $MemberSid, $groupName), 'remove member')) {
        return [pscustomobject]@{ Ok = $false; Method = 'whatif'; Detail = 'not performed' }
    }

    try {
        Remove-LocalGroupMember -Group $groupName -Member $MemberSid -ErrorAction Stop
        return [pscustomobject]@{ Ok = $true; Method = 'Remove-LocalGroupMember'; Detail = '' }
    } catch {
        $first = $_.Exception.Message
    }

    try {
        $group = [ADSI]("WinNT://./{0},group" -f $groupName)
        $group.Remove(("WinNT://{0}" -f $MemberSid))
        return [pscustomobject]@{ Ok = $true; Method = 'ADSI'; Detail = '' }
    } catch {
        return [pscustomobject]@{
            Ok     = $false
            Method = 'ADSI'
            Detail = ('{0}; {1}' -f $first, $_.Exception.Message)
        }
    }
}

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

function New-GGRecord {
    <#
        Section 11.2. One normalized shape for every sink, so SIEM rules do not
        have to be rewritten per transport. Absent fields are omitted rather
        than emitted as null.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Constructs a record in memory. Prompting to build a log line would block every code path that logs.')]
    param(
        [Parameter(Mandatory = $true)][int]$EventId,
        [Parameter(Mandatory = $true)][ValidateSet('action', 'handled', 'noise')][string]$Tier,
        [Parameter(Mandatory = $true)][ValidateSet('low', 'medium', 'high')][string]$Severity,
        [Parameter()][hashtable]$Field = @{}
    )

    # The console keys dedupe, grouping and the fleet grid on host. An empty
    # value would collapse every host into one bucket, so it is never emitted.
    $hostName = $env:COMPUTERNAME
    if ([string]::IsNullOrWhiteSpace($hostName)) { $hostName = [System.Net.Dns]::GetHostName() }

    $record = @{
        ts       = [datetime]::UtcNow.ToString('o')
        tool     = 'groupguard'
        ver      = '1.0'
        host     = $hostName
        variant  = 'agent'
        eventId  = $EventId
        tier     = $Tier
        severity = $Severity
    }
    foreach ($pair in $Field.GetEnumerator()) {
        if ($null -ne $pair.Value -and $pair.Value -ne '') { $record[$pair.Key] = $pair.Value }
    }
    return $record
}

function Write-GGLog {
    <#
        Fans one record out to every enabled sink. A blocked or slow sink must
        never delay a removal, so every send is best-effort and failures are
        swallowed after queueing rather than propagated to the caller.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Record,
        [Parameter(Mandatory = $true)][hashtable]$Config
    )

    $json = ConvertTo-Json -InputObject $Record -Depth 6 -Compress

    if ([bool](Get-GGConfigValue -Config $Config -Key 'sinks.console.enabled' -Fallback $true)) {
        Write-GGConsoleLine -Record $Record
    }

    if ([bool](Get-GGConfigValue -Config $Config -Key 'sinks.file.enabled' -Fallback $true)) {
        $path = [string](Get-GGConfigValue -Config $Config -Key 'sinks.file.path' -Fallback 'C:\ProgramData\gg\gg.log')
        $rotate = [int](Get-GGConfigValue -Config $Config -Key 'sinks.file.rotateMb' -Fallback 10)
        $keep = [int](Get-GGConfigValue -Config $Config -Key 'sinks.file.keep' -Fallback 5)
        Write-GGFileSink -Line $json -FilePath $path -RotateMb $rotate -Keep $keep
    }

    if ([bool](Get-GGConfigValue -Config $Config -Key 'sinks.eventlog.enabled' -Fallback $true)) {
        Write-GGEventLogSink -Record $Record -Line $json
    }

    if ([bool](Get-GGConfigValue -Config $Config -Key 'sinks.syslog.enabled' -Fallback $false)) {
        $server = [string](Get-GGConfigValue -Config $Config -Key 'sinks.syslog.server' -Fallback '')
        $port = [int](Get-GGConfigValue -Config $Config -Key 'sinks.syslog.port' -Fallback 514)
        $protocol = [string](Get-GGConfigValue -Config $Config -Key 'sinks.syslog.protocol' -Fallback 'tcp')
        $validate = [bool](Get-GGConfigValue -Config $Config -Key 'sinks.syslog.validateCertificate' -Fallback $true)
        if (-not (Send-GGSyslog -Record $Record -Line $json -Server $server -Port $port -Protocol $protocol -ValidateCertificate $validate)) {
            Add-GGQueueEntry -Line $json -Config $Config
        }
    }
}

function Write-GGConsoleLine {
    [CmdletBinding()]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '',
        Justification = 'Section 10.4 specifies a console sink; the live feed is the point of the screen.')]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Record
    )

    $time = ([datetime]$Record['ts']).ToLocalTime().ToString('HH:mm:ss')
    $group = ''
    if ($Record.ContainsKey('groupName')) { $group = [string]$Record['groupName'] }
    $member = ''
    if ($Record.ContainsKey('memberSid')) { $member = [string]$Record['memberSid'] }
    $result = ''
    if ($Record.ContainsKey('result')) { $result = [string]$Record['result'] }

    Write-Host ('{0}  {1,-5} {2,-8} {3,-24} {4,-46} {5}' -f
        $time, $Record['eventId'], $Record['tier'], $group, $member, $result)
}

function Write-GGFileSink {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Line,
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter()][int]$RotateMb = 10,
        [Parameter()][int]$Keep = 5
    )

    try {
        $parent = Split-Path -Parent $FilePath
        if ($parent -and -not (Test-Path -LiteralPath $parent)) {
            New-Item -ItemType Directory -Path $parent -Force | Out-Null
        }

        if (Test-Path -LiteralPath $FilePath) {
            $size = (Get-Item -LiteralPath $FilePath).Length
            if ($size -ge ($RotateMb * 1MB)) {
                for ($index = $Keep - 1; $index -ge 1; $index--) {
                    $from = '{0}.{1}' -f $FilePath, $index
                    $to = '{0}.{1}' -f $FilePath, ($index + 1)
                    if (Test-Path -LiteralPath $from) { Move-Item -LiteralPath $from -Destination $to -Force }
                }
                Move-Item -LiteralPath $FilePath -Destination ('{0}.1' -f $FilePath) -Force
            }
        }

        Add-Content -LiteralPath $FilePath -Value $Line -Encoding UTF8
    } catch {
        Write-Verbose ('file sink failed: {0}' -f $_.Exception.Message)
    }
}

function Write-GGEventLogSink {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Record,
        [Parameter(Mandatory = $true)][string]$Line
    )

    try {
        if (-not [System.Diagnostics.EventLog]::SourceExists('GroupGuard')) { return }
        $type = 'Information'
        if ($Record['tier'] -eq 'action') { $type = 'Warning' }
        if ($Record['severity'] -eq 'high') { $type = 'Error' }
        Write-EventLog -LogName Application -Source 'GroupGuard' -EventId ([int]$Record['eventId']) `
            -EntryType $type -Message $Line -ErrorAction Stop
    } catch {
        Write-Verbose ('event log sink failed: {0}' -f $_.Exception.Message)
    }
}

function Send-GGSyslog {
    <#
        RFC 5424 with the section 11.2 object as the message. TCP is preferred
        where reachable: UDP silently discards under load, which is exactly when
        the events matter.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Record,
        [Parameter(Mandatory = $true)][string]$Line,
        [Parameter(Mandatory = $true)][string]$Server,
        [Parameter()][int]$Port = 514,
        [Parameter()][ValidateSet('udp', 'tcp', 'tls')][string]$Protocol = 'tls',
        [Parameter()][bool]$ValidateCertificate = $true
    )

    if (-not $Server) { return $false }

    $severityCode = 6
    if ($Record['severity'] -eq 'medium') { $severityCode = 4 }
    if ($Record['severity'] -eq 'high') { $severityCode = 3 }
    $priority = (16 * 8) + $severityCode

    $stamp = ([datetime]$Record['ts']).ToString('yyyy-MM-ddTHH:mm:ss.ffffffZ')
    $message = '<{0}>1 {1} {2} groupguard - {3} - {4}' -f
        $priority, $stamp, $Record['host'], $Record['eventId'], $Line

    try {
        if ($Protocol -eq 'udp') {
            $client = New-Object System.Net.Sockets.UdpClient
            try {
                $bytes = [System.Text.Encoding]::UTF8.GetBytes($message)
                [void]$client.Send($bytes, $bytes.Length, $Server, $Port)
            } finally {
                $client.Close()
            }
            return $true
        }

        $client = New-Object System.Net.Sockets.TcpClient
        $stream = $null
        $secure = $null
        try {
            # A syslog server that is slow must not hold up a removal.
            $connect = $client.BeginConnect($Server, $Port, $null, $null)
            if (-not $connect.AsyncWaitHandle.WaitOne(1000)) { return $false }
            $client.EndConnect($connect)
            $stream = $client.GetStream()

            if ($Protocol -eq 'tls') {
                # RFC 5425. These records name every privileged account and every
                # subject that touched a monitored group, so on a contested
                # network they are exactly what an adversary wants to collect.
                if ($ValidateCertificate) {
                    $secure = New-Object System.Net.Security.SslStream($stream, $false)
                } else {
                    # Accepting any certificate keeps the traffic unreadable to a
                    # passive listener but not to one that can intercept it. It
                    # exists for a collector using a self-signed certificate and
                    # is a deliberate downgrade, not a default.
                    $callback = [System.Net.Security.RemoteCertificateValidationCallback] {
                        param($SendingObject, $Certificate, $Chain, $PolicyError)
                        # The four-argument shape is fixed by the delegate. Every
                        # one is deliberately ignored: this branch exists to
                        # accept a self-signed collector certificate.
                        [void]$SendingObject; [void]$Certificate; [void]$Chain; [void]$PolicyError
                        return $true
                    }
                    $secure = New-Object System.Net.Security.SslStream($stream, $false, $callback)
                }
                $secure.AuthenticateAsClient($Server)
                $target = $secure
            } else {
                $target = $stream
            }

            # RFC 5425 frames each message with its octet count rather than a
            # newline, because a length prefix cannot be forged from inside the
            # payload.
            if ($Protocol -eq 'tls') {
                $payload = [System.Text.Encoding]::UTF8.GetBytes($message)
                $framed = [System.Text.Encoding]::UTF8.GetBytes(('{0} ' -f $payload.Length))
                $target.Write($framed, 0, $framed.Length)
                $target.Write($payload, 0, $payload.Length)
            } else {
                $bytes = [System.Text.Encoding]::UTF8.GetBytes($message + "`n")
                $target.Write($bytes, 0, $bytes.Length)
            }
            $target.Flush()
        } finally {
            if ($null -ne $secure) { $secure.Dispose() }
            $client.Close()
        }
        return $true
    } catch {
        return $false
    }
}

function Add-GGQueueEntry {
    <#
        Section 1.1. When no sink is reachable, queue to disk and drain in order
        on reconnect, preserving original timestamps rather than rewriting them
        to send time. Oldest is dropped at the cap.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Line,
        [Parameter(Mandatory = $true)][hashtable]$Config
    )

    try {
        $directory = [string](Get-GGConfigValue -Config $Config -Key 'queue.path' -Fallback 'C:\ProgramData\gg\queue')
        if (-not (Test-Path -LiteralPath $directory)) {
            New-Item -ItemType Directory -Path $directory -Force | Out-Null
        }
        $file = Join-Path $directory 'pending.jsonl'
        Add-Content -LiteralPath $file -Value $Line -Encoding UTF8

        $capBytes = [int](Get-GGConfigValue -Config $Config -Key 'queue.capMb' -Fallback 50) * 1MB
        if ((Test-Path -LiteralPath $file) -and (Get-Item -LiteralPath $file).Length -gt $capBytes) {
            $lines = Get-Content -LiteralPath $file
            $keep = $lines[[int]($lines.Count / 2)..($lines.Count - 1)]
            Set-Content -LiteralPath $file -Value $keep -Encoding UTF8
            Write-Verbose ('queue capped, dropped {0} oldest entries' -f [int]($lines.Count / 2))
        }
    } catch {
        Write-Verbose ('queue write failed: {0}' -f $_.Exception.Message)
    }
}

# ---------------------------------------------------------------------------
# Heartbeat and health
# ---------------------------------------------------------------------------

function Send-GGHeartbeat {
    <#
        Section 10.5 liveness beacon. Minimal and dependency-free, because this
        is what tells you a host is alive when nothing else gets through. The
        sequence number is persisted so a gap is detectable rather than merely
        a missing packet.

        Beacon traffic is unauthenticated cleartext. It carries the host, a
        status and a counter, and nothing beyond what is already on the wire.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)][string]$Zone,
        [Parameter()][ValidateSet('ok', 'deg', 'dry')][string]$Status = 'ok',
        [Parameter()][int]$Sequence = 0
    )

    if (-not $Zone) { return $false }
    $name = 'hb-{0}-{1}-{2}.{3}' -f $env:COMPUTERNAME, $Status, $Sequence, $Zone

    try {
        Resolve-DnsName -Name $name -Type A -QuickTimeout -DnsOnly -ErrorAction SilentlyContinue | Out-Null
        return $true
    } catch {
        Write-Verbose 'DNS beacon failed, falling back to ICMP'
    }

    # Buffer size encodes the status where DNS is unavailable.
    $buffer = 64
    if ($Status -eq 'deg') { $buffer = 72 }
    if ($Status -eq 'dry') { $buffer = 80 }

    try {
        Test-Connection -ComputerName $Zone -Count 1 -BufferSize $buffer -Quiet -ErrorAction SilentlyContinue | Out-Null
        return $true
    } catch {
        return $false
    }
}

function Get-GGComponentState {
    <#
        Component-level state for the health record. This is what makes fleet
        health readable without opening a session to any host.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()

    $state = @{}
    foreach ($pair in @(
            @{ Key = 'taskTrigger';   Task = 'GG-Trigger' },
            @{ Key = 'taskReconcile'; Task = 'GG-Reconcile' },
            @{ Key = 'taskWatchdog';  Task = 'GG-Watchdog' },
            @{ Key = 'taskPolicy';    Task = 'GG-Policy' })) {
        $value = 'missing'
        try {
            $task = Get-ScheduledTask -TaskName $pair.Task -ErrorAction Stop
            if ($task.State -eq 'Disabled') { $value = 'disabled' } else { $value = 'running' }
        } catch {
            $value = 'missing'
        }
        $state[$pair.Key] = $value
    }

    # The service control manager's status is the coarse signal, not the answer.
    # It can read Running while the loop that actually reconciles is gone, and
    # this value is what the console shows an operator, so reporting "running"
    # on the strength of the SCM alone puts a green host on the screen with no
    # enforcement behind it. The loop probe lives in the agent; the collector
    # loads this same core and does not have it, hence the guard.
    $service = 'missing'
    try {
        $found = Get-Service -Name 'GroupGuardSvc' -ErrorAction Stop
        if ($found.Status -eq 'Running') { $service = 'running' } else { $service = 'stopped' }
    } catch {
        $service = 'missing'
    }
    if ($service -eq 'running' -and (Get-Command -Name 'Get-GGServiceLoopProcess' -ErrorAction SilentlyContinue)) {
        if (@(Get-GGServiceLoopProcess).Count -eq 0) { $service = 'stopped' }
    }
    $state['service'] = $service

    # Same GUID-addressed check the watchdog uses. The old form matched the
    # English word "Success" in localized output and returned "unknown" on every
    # non-English host, which then showed the whole agent as degraded.
    if (Test-GGAuditSubcategory -Guid $script:GGAuditSubcategory['Security Group Management']) {
        $state['auditPolicy'] = 'ok'
    } else {
        $state['auditPolicy'] = 'disabled'
    }

    return $state
}

function Write-GGHealthRecord {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Config,
        [Parameter(Mandatory = $true)][int]$Sequence,
        [Parameter()][string]$ReentryState = 'ok',
        [Parameter()][int]$SelfHealCount = 0
    )

    $components = Get-GGComponentState
    $components['integrity'] = 'ok'
    $components['reentry'] = $ReentryState

    # The service and the policy task are Tier 2. A Tier 1 install never has
    # them, so their absence is expected, not degradation -- otherwise every
    # Tier 1 host reports DEGRADED forever and the state stops meaning anything.
    # Only the components this tier is responsible for count toward health.
    $coreComponent = @('taskTrigger', 'taskReconcile', 'taskWatchdog', 'integrity', 'reentry', 'auditPolicy')
    $status = 'ok'
    foreach ($name in $coreComponent) {
        if (-not $components.ContainsKey($name)) { continue }
        if (@('running', 'ok') -notcontains [string]$components[$name]) { $status = 'deg' }
    }

    $queueDepth = 0
    try {
        $queueFile = Join-Path ([string](Get-GGConfigValue -Config $Config -Key 'queue.path' -Fallback 'C:\ProgramData\gg\queue')) 'pending.jsonl'
        if (Test-Path -LiteralPath $queueFile) { $queueDepth = @(Get-Content -LiteralPath $queueFile).Count }
    } catch {
        $queueDepth = 0
    }

    $record = New-GGRecord -EventId 9006 -Tier 'noise' -Severity 'low' -Field @{
        seq              = $Sequence
        status           = $status
        version          = $script:GGVersion
        profile          = [string](Get-GGConfigValue -Config $Config -Key 'profile' -Fallback 'staffed')
        mode             = [string](Get-GGConfigValue -Config $Config -Key 'enforcement.mode' -Fallback 'dryrun')
        components       = $components
        selfHealCount15m = $SelfHealCount
        queueDepth       = $queueDepth
    }
    Write-GGLog -Record $record -Config $Config
}

# ---------------------------------------------------------------------------
# Re-entry paths
# ---------------------------------------------------------------------------

function Test-GGReentryPath {
    <#
        Section 4.6. Removing an adversary from a privileged group accomplishes
        nothing if they hold a mechanism to return at will.

        Both checks run in the reconcile loop rather than on an event trigger:
        4657 needs a registry SACL that may not survive contact with the
        adversary, and Sysmon is only available where it is deployed. A few file
        hashes and one registry key cost nothing and cannot be turned off by
        disabling auditing.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter()][string]$ReferencePath = 'C:\ProgramData\gg\reference'
    )

    $finding = New-Object 'System.Collections.Generic.List[psobject]'

    foreach ($directory in @("$env:SystemRoot\System32", "$env:SystemRoot\SysWOW64")) {
        if (-not (Test-Path -LiteralPath $directory)) { continue }

        foreach ($binary in $script:GGAccessibilityBinary) {
            $path = Join-Path $directory $binary
            if (-not (Test-Path -LiteralPath $path)) { continue }

            $reference = Join-Path $ReferencePath ('{0}.{1}.sha256' -f (Split-Path -Leaf $directory), $binary)
            if (-not (Test-Path -LiteralPath $reference)) { continue }

            try {
                $actual = (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash
                $expected = (Get-Content -LiteralPath $reference -Raw).Trim()
                if ($actual -ne $expected) {
                    $finding.Add([pscustomobject]@{
                        Kind     = 'binary'
                        Target   = $path
                        Detail   = ('hash {0}, expected {1}' -f $actual.Substring(0, 8), $expected.Substring(0, 8))
                        Severity = 'high'
                    })
                }
            } catch {
                continue
            }
        }
    }

    # A Debugger value leaves the accessibility binary untouched, so a hash check
    # alone reports the system clean. Enumerate everything and diff, because a
    # legitimate Debugger entry is rare and a diff beats a fixed list.
    try {
        foreach ($subkey in (Get-ChildItem -LiteralPath $script:GGIfeoKey -ErrorAction Stop)) {
            $properties = Get-ItemProperty -LiteralPath $subkey.PSPath -ErrorAction SilentlyContinue
            if ($null -eq $properties) { continue }

            foreach ($name in @('Debugger', 'GlobalFlag')) {
                if ((Get-GGPropertyName -InputObject $properties) -contains $name) {
                    $finding.Add([pscustomobject]@{
                        Kind     = 'ifeo'
                        Target   = ('{0}\{1}' -f $subkey.PSChildName, $name)
                        Detail   = [string]$properties.$name
                        Severity = 'high'
                    })
                }
            }
        }
    } catch {
        Write-Verbose 'IFEO key not enumerable'
    }

    return $finding.ToArray()
}

function Repair-GGReentryPath {
    <#
        Restoring a known binary and deleting a Debugger value have bounded,
        well-understood consequences, which is why these are remediated
        automatically while identity attributes are not.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([psobject])]
    param(
        [Parameter(Mandatory = $true)][psobject]$Finding,
        [Parameter()][string]$ReferencePath = 'C:\ProgramData\gg\reference'
    )

    if ($Finding.Kind -eq 'ifeo') {
        $parts = $Finding.Target.Split('\')
        $key = Join-Path $script:GGIfeoKey $parts[0]
        if (-not $PSCmdlet.ShouldProcess($Finding.Target, 'delete IFEO value')) {
            return [pscustomobject]@{ Ok = $false; Detail = 'not performed' }
        }
        try {
            Remove-ItemProperty -LiteralPath $key -Name $parts[1] -Force -ErrorAction Stop
            return [pscustomobject]@{ Ok = $true; Detail = 'value deleted' }
        } catch {
            return [pscustomobject]@{ Ok = $false; Detail = $_.Exception.Message }
        }
    }

    # Do not restore from WinSxS without verifying the source: an adversary with
    # admin can reach that too. The reference copy is the only trusted source.
    $binary = Split-Path -Leaf $Finding.Target
    $flavour = Split-Path -Leaf (Split-Path -Parent $Finding.Target)
    $source = Join-Path $ReferencePath ('{0}.{1}' -f $flavour, $binary)

    if (-not (Test-Path -LiteralPath $source)) {
        return [pscustomobject]@{ Ok = $false; Detail = 'no reference copy to restore from' }
    }
    if (-not $PSCmdlet.ShouldProcess($Finding.Target, 'restore from reference copy')) {
        return [pscustomobject]@{ Ok = $false; Detail = 'not performed' }
    }

    try {
        Copy-Item -LiteralPath $source -Destination $Finding.Target -Force -ErrorAction Stop
        return [pscustomobject]@{ Ok = $true; Detail = 'restored from reference copy' }
    } catch {
        return [pscustomobject]@{ Ok = $false; Detail = $_.Exception.Message }
    }
}

# ---------------------------------------------------------------------------
# Event parsing
# ---------------------------------------------------------------------------

function Read-GGGroupEvent {
    <#
        Section 4.4. Parsed from the event XML EventData by Data Name, never
        from rendered message text: field labels are not consistent across the
        group-event family, 4756 uses different labels again, and SID resolution
        changes the rendered output for orphaned SIDs.

        The 4735 that commonly precedes 4732 with no visible change is not
        returned, and each added member produces its own event, so the caller
        deduplicates on (TargetSid, MemberSid, SubjectLogonId).
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter()][int]$MaxEvent = 200,
        [Parameter()][int]$WithinSeconds = 300
    )

    $after = [datetime]::Now.AddSeconds(-1 * $WithinSeconds)
    $events = @()
    try {
        $events = Get-WinEvent -FilterHashtable @{
            LogName   = 'Security'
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
        foreach ($node in $xml.Event.EventData.Data) {
            if ($node.Name) { $data[[string]$node.Name] = [string]$node.'#text' }
        }

        $memberSid = ''
        if ($data.ContainsKey('MemberSid')) { $memberSid = $data['MemberSid'] }
        $targetSid = ''
        if ($data.ContainsKey('TargetSid')) { $targetSid = $data['TargetSid'] }
        if (-not $memberSid -or -not $targetSid) { continue }

        $subjectSid = ''
        if ($data.ContainsKey('SubjectUserSid')) { $subjectSid = $data['SubjectUserSid'] }
        $logonId = ''
        if ($data.ContainsKey('SubjectLogonId')) { $logonId = $data['SubjectLogonId'] }

        $key = '{0}|{1}|{2}' -f $targetSid, $memberSid, $logonId
        if (-not $seen.Add($key)) { continue }

        $subjectName = ''
        if ($data.ContainsKey('SubjectUserName')) { $subjectName = $data['SubjectUserName'] }
        $targetName = ''
        if ($data.ContainsKey('TargetUserName')) { $targetName = $data['TargetUserName'] }

        $parsed.Add([pscustomobject]@{
            EventId        = [int]$logEntry.Id
            TimeCreated    = $logEntry.TimeCreated
            GroupSid       = $targetSid
            GroupName      = $targetName
            MemberSid      = $memberSid
            SubjectSid     = $subjectSid
            SubjectName    = $subjectName
            SubjectLogonId = $logonId
        })
    }

    return $parsed.ToArray()
}

# ---------------------------------------------------------------------------
# Reconciliation
# ---------------------------------------------------------------------------

function Invoke-GGReconcile {
    <#
        Layer 3. Reads live membership and corrects divergence regardless of what
        the event log shows. This is the layer that survives log clearing, audit
        disabling, and any technique that never produces a group-addition event,
        which is why it is authoritative and the event trigger is an optimization.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([psobject])]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Config,
        [Parameter(Mandatory = $true)][hashtable]$Baseline,
        [Parameter()][string[]]$InlineSid = @(),
        [Parameter()][switch]$Enforce
    )

    $runtime = Get-GGRuntimeState
    $protected = @(Get-GGProtectedSid -Config $Config)
    $depth = [int](Get-GGConfigValue -Config $Config -Key 'enforcement.recurseDepth' -Fallback 3)
    $unattended = [bool](Get-GGConfigValue -Config $Config -Key 'enforcement.unattended' -Fallback $false)

    $detected = 0
    $removed = 0
    $failed = 0
    $skipped = 0

    foreach ($group in (Get-GGMonitoredGroup -Baseline $Baseline)) {
        $members = @(Get-GGGroupMember -GroupSid $group.Sid -Depth $depth)
        if ($members.Count -eq 0) { continue }

        $allowlist = Resolve-GGAllowlist -GroupSid $group.Sid -Baseline $Baseline -InlineSid $InlineSid
        $violations = @(Test-GGViolation -GroupSid $group.Sid -Member $members -Allowlist $allowlist)

        # Section 6.5: an alert with no reader is not a control, so alert-action
        # groups are promoted to remove when nobody is watching.
        $action = $group.Action
        if ($unattended -and $action -eq 'alert') { $action = 'remove' }

        foreach ($violation in $violations) {
            $detected++

            $field = @{
                groupSid    = $group.Sid
                groupName   = $group.Name
                memberSid   = $violation.MemberSid
                memberName  = $violation.Name
                mode        = [string](Get-GGConfigValue -Config $Config -Key 'enforcement.mode' -Fallback 'dryrun')
                unattended  = $unattended
                action      = 'remove'
                sourceEventId = 0
            }

            Write-GGLog -Config $Config -Record (New-GGRecord -EventId 9001 -Tier 'handled' -Severity 'medium' -Field (
                $field + @{ result = 'unauthorized member present' }))

            $safety = Test-GGSafety -Config $Config -GroupSid $group.Sid -MemberSid $violation.MemberSid `
                -GroupAction $action -ProtectedSid $protected -Baseline $Baseline `
                -CurrentMember $members -Allowlist $allowlist -RuntimeState $runtime

            if (-not $safety.Allowed) {
                $skipped++
                Write-GGLog -Config $Config -Record (New-GGRecord -EventId 9009 -Tier 'handled' -Severity $safety.Severity -Field (
                    $field + @{ result = ('not removed: {0}' -f $safety.Reason) }))
                continue
            }

            if (-not $Enforce) {
                Write-GGLog -Config $Config -Record (New-GGRecord -EventId 9009 -Tier 'handled' -Severity 'medium' -Field (
                    $field + @{ result = 'would remove (dry run)' }))
                continue
            }

            # The rollback record is written before the removal. A removal that
            # could not be journaled must not proceed (section 9.1): without the
            # record the action is not reversible, which is the one property that
            # makes unattended enforcement defensible.
            $rollbackId = Write-GGRollbackRecord -GroupSid $group.Sid -GroupName $group.Name `
                -MemberSid $violation.MemberSid -MemberName $violation.Name -Confidence 'medium' -Confirm:$false
            if ($rollbackId -lt 0) {
                $skipped++
                Write-GGLog -Config $Config -Record (New-GGRecord -EventId 9009 -Tier 'action' -Severity 'high' -Field (
                    $field + @{ result = 'not removed: rollback record could not be written' }))
                continue
            }

            $started = [datetime]::UtcNow
            $outcome = Remove-GGMember -GroupSid $group.Sid -MemberSid $violation.MemberSid
            $elapsed = [int]([datetime]::UtcNow - $started).TotalMilliseconds

            if ($outcome.Ok) {
                $removed++
                $runtime['Removal'] += @{
                    ts     = [datetime]::UtcNow.ToString('o')
                    group  = $group.Sid
                    member = $violation.MemberSid
                }
                $tier = 'handled'
                if ($safety.Escalate -or $group.Scope -eq 'domain') { $tier = 'action' }

                Write-GGLog -Config $Config -Record (New-GGRecord -EventId 9002 -Tier $tier -Severity $safety.Severity -Field (
                    $field + @{ result = 'removed'; elapsedMs = $elapsed; rollbackId = $rollbackId }))
            } else {
                $failed++
                Write-GGLog -Config $Config -Record (New-GGRecord -EventId 9003 -Tier 'action' -Severity 'high' -Field (
                    $field + @{ result = ('removal failed: {0}' -f $outcome.Detail); elapsedMs = $elapsed }))
            }
        }
    }

    $reentryState = 'ok'
    if ([bool](Get-GGConfigValue -Config $Config -Key 'reentry.enabled' -Fallback $true)) {
        foreach ($finding in (Test-GGReentryPath)) {
            $reentryState = 'compromised'
            $detail = $finding.Detail
            if ($Enforce -and [bool](Get-GGConfigValue -Config $Config -Key 'reentry.remediate' -Fallback $true)) {
                $repair = Repair-GGReentryPath -Finding $finding
                $detail = ('{0}; {1}' -f $finding.Detail, $repair.Detail)
                if ($repair.Ok) { $reentryState = 'remediated' }
            }
            Write-GGLog -Config $Config -Record (New-GGRecord -EventId 9017 -Tier 'action' -Severity 'high' -Field @{
                action = $finding.Kind
                result = ('{0}: {1}' -f $finding.Target, $detail)
            })
        }
    }

    $runtime['Sequence'] = [int]$runtime['Sequence'] + 1
    Set-GGRuntimeState -State $runtime -Confirm:$false

    return [pscustomobject]@{
        Detected = $detected
        Removed  = $removed
        Failed   = $failed
        Skipped  = $skipped
        Sequence = $runtime['Sequence']
        Reentry  = $reentryState
    }
}
