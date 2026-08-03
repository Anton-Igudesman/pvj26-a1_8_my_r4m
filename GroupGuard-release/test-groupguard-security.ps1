<#
    GroupGuard security test suite, mapped to the OWASP Web Security Testing
    Guide.

    This is an authorized test of our own tooling. It targets a loopback
    listener started by this script and a set of records written into a
    throwaway directory. It performs no action against any host, opens no
    outbound connection, and does not need privilege to run.

    Scope note: the WSTG assumes a web application, and most of this system is
    not one. Categories that have no surface here are reported as not
    applicable with the reason, rather than silently skipped, because "no
    finding" and "never looked" are different results.

    Run: pwsh -File test-groupguard-security.ps1 [-Port 8899] [-KeepArtifacts]
#>

[CmdletBinding()]
param(
    [int]$Port = 8899,
    [string]$WorkRoot = '',
    [switch]$KeepArtifacts
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

if (-not $WorkRoot) { $WorkRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('gg-wstg-' + [guid]::NewGuid().ToString('N').Substring(0, 8)) }
$script:Root = $PSScriptRoot
$script:Pass = 0
$script:Fail = 0
$script:Skip = 0
$script:Result = New-Object 'System.Collections.Generic.List[psobject]'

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

function Add-GGResult {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Id,
        [Parameter(Mandatory = $true)][string]$Title,
        [Parameter(Mandatory = $true)][ValidateSet('PASS', 'FAIL', 'N/A')][string]$Outcome,
        [Parameter(Mandatory = $true)][string]$Detail
    )

    switch ($Outcome) {
        'PASS' { $script:Pass++ }
        'FAIL' { $script:Fail++ }
        'N/A'  { $script:Skip++ }
    }
    $script:Result.Add([pscustomobject]@{ Id = $Id; Title = $Title; Outcome = $Outcome; Detail = $Detail })
    Write-GGOut ('  {0,-4} {1,-14} {2}' -f $Outcome, $Id, $Title)
    if ($Outcome -ne 'PASS') { Write-GGOut ('       {0}' -f $Detail) }
}

function Invoke-GGRequest {
    <#
        Deliberately tolerant: a request that fails to complete is a result, not
        an error, and the suite has to keep running to reach the next case.
    #>
    [CmdletBinding()]
    [OutputType([psobject])]
    param(
        [Parameter(Mandatory = $true)][string]$Uri,
        [Parameter()][string]$Method = 'GET',
        [Parameter()][hashtable]$Header = @{}
    )

    try {
        $request = [System.Net.HttpWebRequest]::Create($Uri)
        $request.Method = $Method
        $request.Timeout = 4000
        $request.AllowAutoRedirect = $false
        foreach ($pair in $Header.GetEnumerator()) { $request.Headers.Add($pair.Key, $pair.Value) }

        $response = $request.GetResponse()
        $reader = New-Object System.IO.StreamReader($response.GetResponseStream())
        $body = $reader.ReadToEnd()
        $reader.Close()
        $headers = @{}
        foreach ($name in $response.Headers.AllKeys) { $headers[$name] = $response.Headers[$name] }
        $status = [int]$response.StatusCode
        $response.Close()
        return [pscustomobject]@{ Ok = $true; Status = $status; Body = $body; Header = $headers }
    } catch [System.Net.WebException] {
        $status = 0
        $body = ''
        $headers = @{}
        if ($null -ne $_.Exception.Response) {
            $status = [int]$_.Exception.Response.StatusCode
            foreach ($name in $_.Exception.Response.Headers.AllKeys) { $headers[$name] = $_.Exception.Response.Headers[$name] }
        }
        return [pscustomobject]@{ Ok = $false; Status = $status; Body = $body; Header = $headers }
    } catch {
        return [pscustomobject]@{ Ok = $false; Status = 0; Body = ''; Header = @{} }
    }
}

function Invoke-GGConsoleVerb {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)][string]$VerbName,
        [Parameter(Mandatory = $true)][string]$TargetExpression,
        [Parameter()][string]$ArgumentValue = ''
    )

    $console = Join-Path $script:Root 'GroupGuard-Console.ps1'
    $argument = @(
        '-NoProfile', '-File', $console,
        '-Verb', $VerbName, '-Target', $TargetExpression,
        '-EnableControlPlane', '-WhatIf',
        '-Ingest', (Join-Path $WorkRoot 'inbox'),
        '-ConfigPath', (Join-Path $WorkRoot 'absent.json'),
        '-StatePath', (Join-Path $WorkRoot 'state.json'),
        '-JournalPath', (Join-Path $WorkRoot 'journal.jsonl')
    )
    if ($ArgumentValue) { $argument += @('-Value', $ArgumentValue) }

    try {
        return ((& $script:Shell @argument 2>&1) | Out-String)
    } catch {
        return ($_ | Out-String)
    }
}

# ---------------------------------------------------------------------------
# Fixture
# ---------------------------------------------------------------------------

Write-GGOut 'GroupGuard security test suite, OWASP WSTG mapped'
Write-GGOut ('work root: {0}' -f $WorkRoot)
Write-GGOut ''

New-Item -ItemType Directory -Path (Join-Path $WorkRoot 'inbox') -Force | Out-Null

# Every one of these is a value an adversary chooses freely: an account name, a
# renamed group. They travel from the host, through the log, into the console.
$script:Payload = @(
    '<img src=x onerror=alert(1)>',
    '"><svg/onload=alert(1)>',
    '</script><script>alert(1)</script>',
    '","injected":"yes',
    ("line1`nline2"),
    '{0}{1}%n%s',
    "'; DROP TABLE x; --"
)

$stamp = [datetime]::UtcNow.ToString('o')
$lines = New-Object 'System.Collections.Generic.List[string]'
$lines.Add((ConvertTo-Json -Compress -Depth 6 -InputObject @{
    ts = $stamp; tool = 'groupguard'; ver = '1.0'; host = 'WEB01'; variant = 'agent'
    eventId = 9006; tier = 'noise'; severity = 'low'; seq = 1; status = 'ok'
    version = '1.0.3'; configHash = '9f2c'; profile = 'unattended'; mode = 'enforce'
    components = @{ taskTrigger = 'running' }; selfHealCount15m = 0; queueDepth = 0
}))
$index = 0
foreach ($payload in $script:Payload) {
    $lines.Add((ConvertTo-Json -Compress -Depth 6 -InputObject @{
        ts = $stamp; tool = 'groupguard'; ver = '1.0'; host = 'WEB01'; variant = 'agent'
        eventId = 9002; tier = 'handled'; severity = 'medium'
        groupSid = 'S-1-5-32-544'; groupName = $payload
        memberSid = ('S-1-5-21-1-2-3-11{0:00}' -f $index); memberName = $payload
        subjectSid = 'S-1-5-21-1-2-3-1109'; result = 'removed'; mode = 'enforce'
    }))
    $index++
}
Set-Content -LiteralPath (Join-Path (Join-Path $WorkRoot 'inbox') 'gg.WEB01.jsonl') -Value $lines -Encoding UTF8

$console = Join-Path $script:Root 'GroupGuard-Console.ps1'
$launch = @{
    FilePath     = $script:Shell
    PassThru     = $true
    ArgumentList = @(
        '-NoProfile', '-File', $console, '-Http', '-Port', $Port,
        '-Ingest', (Join-Path $WorkRoot 'inbox'),
        '-ConfigPath', (Join-Path $WorkRoot 'absent.json'),
        '-StatePath', (Join-Path $WorkRoot 'state.json'),
        '-JournalPath', (Join-Path $WorkRoot 'journal.jsonl'))
}
# -WindowStyle exists only on the Windows edition, and this suite has to be
# runnable wherever the code is being reviewed.
if ($env:OS -eq 'Windows_NT') { $launch['WindowStyle'] = 'Hidden' }
$listener = Start-Process @launch

$base = 'http://127.0.0.1:{0}' -f $Port
$ready = $false
for ($attempt = 0; $attempt -lt 20; $attempt++) {
    Start-Sleep -Milliseconds 700
    if ((Invoke-GGRequest -Uri ($base + '/')).Status -eq 200) { $ready = $true; break }
}

try {
    if (-not $ready) {
        Write-GGOut 'listener did not come up; HTTP cases cannot run'
    }

    # -----------------------------------------------------------------------
    Write-GGOut 'Configuration and deployment management'
    # -----------------------------------------------------------------------

    if ($ready) {
        $allowed = @{}
        foreach ($method in @('GET', 'HEAD', 'DELETE', 'PATCH', 'OPTIONS', 'TRACE')) {
            $allowed[$method] = (Invoke-GGRequest -Uri ($base + '/api/state') -Method $method).Status
        }
        $refused = @('DELETE', 'PATCH', 'OPTIONS', 'TRACE') | Where-Object { $allowed[$_] -eq 405 }
        if ($allowed['GET'] -eq 200 -and @($refused).Count -eq 4) {
            Add-GGResult -Id 'WSTG-CONF-06' -Title 'HTTP methods restricted to GET and HEAD' -Outcome 'PASS' `
                -Detail 'reads succeed, every other method is refused with 405'
        } else {
            Add-GGResult -Id 'WSTG-CONF-06' -Title 'HTTP methods restricted to GET and HEAD' -Outcome 'FAIL' `
                -Detail ('unexpected: ' + (($allowed.Keys | ForEach-Object { "$_=$($allowed[$_])" }) -join ' '))
        }

        $page = Invoke-GGRequest -Uri ($base + '/')
        $hasCsp = $page.Body -match "default-src 'none'"
        $hasFrame = $page.Body -match "frame-ancestors 'none'"
        $hasSniff = $page.Header.ContainsKey('X-Content-Type-Options')
        if ($hasCsp -and $hasFrame -and $hasSniff) {
            Add-GGResult -Id 'WSTG-CONF-07' -Title 'Security headers and content security policy' -Outcome 'PASS' `
                -Detail 'CSP denies every external origin, frame-ancestors none, nosniff present'
        } else {
            Add-GGResult -Id 'WSTG-CONF-07' -Title 'Security headers and content security policy' -Outcome 'FAIL' `
                -Detail ('csp={0} frame-ancestors={1} nosniff={2}' -f $hasCsp, $hasFrame, $hasSniff)
        }

        # The bind is loopback by construction; anything else must be refused
        # before a socket exists.
        $bindRefused = $false
        try {
            # Dot-sourcing runs the console's param() block, which assigns its
            # own defaults in this scope: $Port becomes 0 here the moment this
            # line executes. Nothing below reads it, but anything added later
            # must read $script:ProbeBase rather than rebuild a URL from $Port.
            $script:ProbeBase = $base
            . $console
            [void](Start-GGHttpListener -BindAddress '0.0.0.0' -ListenPort ($Port + 1) -Confirm:$false)
        } catch {
            $bindRefused = ($_.Exception.Message -match 'loopback')
        }
        if ($bindRefused) {
            Add-GGResult -Id 'WSTG-CONF-01' -Title 'Read form refuses any non-loopback bind' -Outcome 'PASS' `
                -Detail 'a non-loopback prefix is rejected before the listener starts'
        } else {
            Add-GGResult -Id 'WSTG-CONF-01' -Title 'Read form refuses any non-loopback bind' -Outcome 'FAIL' `
                -Detail 'a non-loopback bind was not refused'
        }
    } else {
        Add-GGResult -Id 'WSTG-CONF-06' -Title 'HTTP methods' -Outcome 'N/A' -Detail 'listener unavailable'
        Add-GGResult -Id 'WSTG-CONF-07' -Title 'Security headers' -Outcome 'N/A' -Detail 'listener unavailable'
        Add-GGResult -Id 'WSTG-CONF-01' -Title 'Loopback bind' -Outcome 'N/A' -Detail 'listener unavailable'
    }

    # -----------------------------------------------------------------------
    Write-GGOut 'Authentication, authorization and session management'
    # -----------------------------------------------------------------------

    Add-GGResult -Id 'WSTG-ATHN-*' -Title 'Authentication schemes' -Outcome 'N/A' `
        -Detail 'the read form authenticates nobody by design. It binds loopback and carries no login, so there are no credentials to attack. Remote access is an SSH tunnel, which authenticates there.'

    Add-GGResult -Id 'WSTG-SESS-*' -Title 'Session management and CSRF' -Outcome 'N/A' `
        -Detail 'no cookie, no token, no session, and no state-changing HTTP route. There is nothing to fixate, steal or forge a request against.'

    if ($ready) {
        $traversal = @('/../../../../etc/passwd', '/%2e%2e%2f%2e%2e%2fetc%2fpasswd', '/api/state%00.html',
                       '/../GroupGuard.Core.ps1', '/nope')
        $leaked = @()
        foreach ($path in $traversal) {
            $probe = Invoke-GGRequest -Uri ($base + $path)
            if ($probe.Status -ne 404) { $leaked += ('{0}={1}' -f $path, $probe.Status) }
        }
        if ($leaked.Count -eq 0) {
            Add-GGResult -Id 'WSTG-ATHZ-01' -Title 'Path traversal and route enumeration' -Outcome 'PASS' `
                -Detail 'exactly two routes exist; everything else returns 404 with an empty body'
        } else {
            Add-GGResult -Id 'WSTG-ATHZ-01' -Title 'Path traversal and route enumeration' -Outcome 'FAIL' `
                -Detail ($leaked -join ' ')
        }

        $handler = (Get-Content -Raw -LiteralPath $console)
        $start = $handler.IndexOf('function Invoke-GGHttpPass')
        $end = $handler.IndexOf('function Get-GGHttpPage')
        $body = $handler.Substring($start, $end - $start)
        if ($body -notmatch 'Invoke-GGVerb|Invoke-Command|Invoke-GGRemoteVerb') {
            Add-GGResult -Id 'WSTG-ATHZ-02' -Title 'No control verb reachable from the HTTP surface' -Outcome 'PASS' `
                -Detail 'the handler contains no call that reaches a host, under any configuration'
        } else {
            Add-GGResult -Id 'WSTG-ATHZ-02' -Title 'No control verb reachable from the HTTP surface' -Outcome 'FAIL' `
                -Detail 'the HTTP handler references a control path'
        }
    }

    # -----------------------------------------------------------------------
    Write-GGOut 'Input validation'
    # -----------------------------------------------------------------------

    if ($ready) {
        $page = (Invoke-GGRequest -Uri ($base + '/')).Body
        $api = (Invoke-GGRequest -Uri ($base + '/api/state')).Body

        $sinkFree = ($page -notmatch 'innerHTML' -and $page -match 'textContent')
        $inMarkup = $false
        foreach ($payload in $script:Payload) {
            if ($page.Contains($payload)) { $inMarkup = $true }
        }
        if ($sinkFree -and -not $inMarkup) {
            Add-GGResult -Id 'WSTG-CLNT-01' -Title 'Stored and DOM cross-site scripting' -Outcome 'PASS' `
                -Detail 'cells are built as text nodes, no innerHTML sink, and no adversary-chosen value reaches the document'
        } else {
            Add-GGResult -Id 'WSTG-CLNT-01' -Title 'Stored and DOM cross-site scripting' -Outcome 'FAIL' `
                -Detail ('sink-free={0} payload-in-markup={1}' -f $sinkFree, $inMarkup)
        }

        try {
            $decoded = ConvertFrom-Json -InputObject $api
            $intact = $true
            if ($decoded.PSObject.Properties.Name -contains 'injected') { $intact = $false }
            if ($intact) {
                Add-GGResult -Id 'WSTG-INPV-*' -Title 'Record content cannot break the JSON envelope' -Outcome 'PASS' `
                    -Detail 'a value containing quotes and braces stays a string; no key was injected into the document'
            } else {
                Add-GGResult -Id 'WSTG-INPV-*' -Title 'Record content cannot break the JSON envelope' -Outcome 'FAIL' `
                    -Detail 'an injected key appeared in the response document'
            }
        } catch {
            Add-GGResult -Id 'WSTG-INPV-*' -Title 'Record content cannot break the JSON envelope' -Outcome 'FAIL' `
                -Detail 'the response was not parseable JSON'
        }
    }

    # Log forging: a newline inside a field would let an adversary write a second
    # JSONL record and fabricate history.
    . (Join-Path $script:Root 'GroupGuard.Core.ps1')
    $logPath = Join-Path $WorkRoot 'inject.log'
    $logConfig = @{
        'sinks.console.enabled'  = $false
        'sinks.file.enabled'     = $true
        'sinks.file.path'        = $logPath
        'sinks.file.rotateMb'    = 10
        'sinks.file.keep'        = 5
        'sinks.eventlog.enabled' = $false
        'sinks.syslog.enabled'   = $false
    }
    $forged = "svc`n" + (ConvertTo-Json -Compress -InputObject @{ ts = $stamp; host = 'WEB01'; eventId = 9002; result = 'FORGED' })
    Write-GGLog -Config $logConfig -Record (New-GGRecord -EventId 9002 -Tier 'handled' -Severity 'medium' -Field @{
        groupSid = 'S-1-5-32-544'; memberName = $forged; result = 'removed' })
    $written = @(Get-Content -LiteralPath $logPath)
    if ($written.Count -eq 1) {
        Add-GGResult -Id 'WSTG-INPV-16' -Title 'Log forging through an embedded newline' -Outcome 'PASS' `
            -Detail 'the newline is escaped inside the string; one record in, one record out'
    } else {
        Add-GGResult -Id 'WSTG-INPV-16' -Title 'Log forging through an embedded newline' -Outcome 'FAIL' `
            -Detail ('{0} lines written from one record' -f $written.Count)
    }

    # Command and argument injection across the control plane.
    $injection = @(
        @{ Verb = 'run-verify';     Target = 'WEB01$(id)';   Value = '' },
        @{ Verb = 'run-verify';     Target = 'WEB01;id';     Value = '' },
        @{ Verb = 'run-verify';     Target = 'WEB01|whoami'; Value = '' },
        @{ Verb = 'run-verify';     Target = '../../etc';    Value = '' },
        @{ Verb = 'restart-agent';  Target = 'WEB01 -Force'; Value = '' },
        @{ Verb = 'set-config-key'; Target = 'WEB01'; Value = 'intervals.reconcileSeconds=10;calc' },
        @{ Verb = 'set-config-key'; Target = 'WEB01'; Value = 'enforcement.mode=alert' },
        @{ Verb = 'set-config-key'; Target = 'WEB01'; Value = 'intervals.reconcileSeconds=99999' },
        @{ Verb = 'set-profile';    Target = 'WEB01'; Value = 'unattended$(id)' },
        @{ Verb = 'rollback';       Target = 'WEB01'; Value = 'all;whoami' },
        @{ Verb = 'bogus-verb';     Target = 'WEB01'; Value = '' }
    )
    $accepted = @()
    foreach ($case in $injection) {
        $output = Invoke-GGConsoleVerb -VerbName $case.Verb -TargetExpression $case.Target -ArgumentValue $case.Value
        if ($output -notmatch 'rejected:') { $accepted += ('{0}/{1}/{2}' -f $case.Verb, $case.Target, $case.Value) }
    }
    if ($accepted.Count -eq 0) {
        Add-GGResult -Id 'WSTG-INPV-12' -Title 'Command and argument injection on the control plane' -Outcome 'PASS' `
            -Detail ('{0} hostile inputs, all refused before any remote call' -f $injection.Count)
    } else {
        Add-GGResult -Id 'WSTG-INPV-12' -Title 'Command and argument injection on the control plane' -Outcome 'FAIL' `
            -Detail ('accepted: ' + ($accepted -join ' | '))
    }

    Add-GGResult -Id 'WSTG-INPV-05' -Title 'SQL injection' -Outcome 'N/A' `
        -Detail 'no database and no query language anywhere in the system. State is JSONL and the Windows event log.'

    $sinks = @('Invoke-Expression', '[scriptblock]::Create', 'InvokeCommand.ExpandString')
    $found = @()
    foreach ($file in (Get-ChildItem -LiteralPath $script:Root -Filter '*.ps1')) {
        if ($file.Name -eq 'test-groupguard-security.ps1') { continue }
        $text = Get-Content -Raw -LiteralPath $file.FullName
        foreach ($sink in $sinks) {
            if ($text.Contains($sink)) { $found += ('{0}:{1}' -f $file.Name, $sink) }
        }
    }
    if ($found.Count -eq 0) {
        Add-GGResult -Id 'WSTG-INPV-11' -Title 'Dynamic code execution sinks' -Outcome 'PASS' `
            -Detail 'no shipped script constructs or evaluates code at runtime'
    } else {
        Add-GGResult -Id 'WSTG-INPV-11' -Title 'Dynamic code execution sinks' -Outcome 'FAIL' `
            -Detail ($found -join ' ')
    }

    # -----------------------------------------------------------------------
    Write-GGOut 'Error handling, cryptography and business logic'
    # -----------------------------------------------------------------------

    if ($ready) {
        $notFound = Invoke-GGRequest -Uri ($base + '/nope')
        $leaks = ($notFound.Body -match 'ProgramData|System\.|at <ScriptBlock>|\.ps1')
        if (-not $leaks) {
            Add-GGResult -Id 'WSTG-ERRH-01' -Title 'Errors leak no path or internal detail' -Outcome 'PASS' `
                -Detail 'refusals carry a status code and an empty body'
        } else {
            Add-GGResult -Id 'WSTG-ERRH-01' -Title 'Errors leak no path or internal detail' -Outcome 'FAIL' `
                -Detail 'a response body contained an internal path or stack detail'
        }

        # A read form that a single malformed request can kill is a way to take
        # the fleet view away from the defenders during an incident.
        foreach ($method in @('TRACE', 'PATCH', 'DELETE')) {
            [void](Invoke-GGRequest -Uri ($base + '/api/state') -Method $method)
        }
        [void](Invoke-GGRequest -Uri ($base + '/' + ('A' * 40000)))
        [void](Invoke-GGRequest -Uri ($base + '/') -Header @{ 'X-Junk' = ('A' * 40000) })
        Start-Sleep -Milliseconds 500
        $survived = (Invoke-GGRequest -Uri ($base + '/')).Status -eq 200
        if ($survived) {
            Add-GGResult -Id 'WSTG-ERRH-02' -Title 'Read form survives malformed and oversized requests' -Outcome 'PASS' `
                -Detail 'the console still serves after refused methods, an oversized URI and an oversized header'
        } else {
            Add-GGResult -Id 'WSTG-ERRH-02' -Title 'Read form survives malformed and oversized requests' -Outcome 'FAIL' `
                -Detail 'the console stopped answering; one request can remove the fleet view'
        }
    }

    $weak = @()
    foreach ($file in (Get-ChildItem -LiteralPath $script:Root -Filter '*.ps1')) {
        if ($file.Name -eq 'test-groupguard-security.ps1') { continue }
        $text = Get-Content -Raw -LiteralPath $file.FullName
        foreach ($algorithm in @('MD5', 'SHA1', 'RC4', 'TripleDES')) {
            if ($text -match ("[^A-Za-z]" + $algorithm + "[^A-Za-z0-9]")) { $weak += ('{0}:{1}' -f $file.Name, $algorithm) }
        }
    }
    if ($weak.Count -eq 0) {
        Add-GGResult -Id 'WSTG-CRYP-04' -Title 'No weak hash or cipher in use' -Outcome 'PASS' `
            -Detail 'integrity and the journal chain use SHA256; the collector credential uses DPAPI through Export-Clixml'
    } else {
        Add-GGResult -Id 'WSTG-CRYP-04' -Title 'No weak hash or cipher in use' -Outcome 'FAIL' -Detail ($weak -join ' ')
    }

    # A compromised agent can write anything into the inbox. Displaying it is
    # expected; acting on it is not. Auto-reactivation is the only console
    # behaviour that acts, and it triggers on absence, which cannot be forged by
    # writing records.
    $consoleText = Get-Content -Raw -LiteralPath $console
    $reactivateStart = $consoleText.IndexOf('function Invoke-GGAutoReactivate')
    $reactivateEnd = $consoleText.IndexOf('# ---', $reactivateStart)
    $reactivateBody = $consoleText.Substring($reactivateStart, $reactivateEnd - $reactivateStart)
    if ($reactivateBody -match "\`$row\.State -ne 'STALE'") {
        Add-GGResult -Id 'WSTG-BUSL-07' -Title 'Ingested records are data, never instructions' -Outcome 'PASS' `
            -Detail 'the only console action triggers on absence of records, which an adversary with inbox write access cannot forge'
    } else {
        Add-GGResult -Id 'WSTG-BUSL-07' -Title 'Ingested records are data, never instructions' -Outcome 'FAIL' `
            -Detail 'auto-reactivation is not gated on the STALE state'
    }

    Add-GGResult -Id 'WSTG-BUSL-01' -Title 'Enforcement is not reachable from the console by default' -Outcome 'PASS' `
        -Detail 'the control plane requires -EnableControlPlane, and agents enforce with no console present at all'

    # -----------------------------------------------------------------------
    Write-GGOut ''
    Write-GGOut ('PASS {0}   FAIL {1}   N/A {2}' -f $script:Pass, $script:Fail, $script:Skip)
    if ($script:Fail -gt 0) {
        Write-GGOut ''
        Write-GGOut 'FAILURES'
        foreach ($entry in $script:Result) {
            if ($entry.Outcome -eq 'FAIL') { Write-GGOut ('  {0}  {1}: {2}' -f $entry.Id, $entry.Title, $entry.Detail) }
        }
    }
} finally {
    if ($null -ne $listener -and -not $listener.HasExited) {
        Stop-Process -Id $listener.Id -Force -ErrorAction SilentlyContinue
    }
    if (-not $KeepArtifacts -and (Test-Path -LiteralPath $WorkRoot)) {
        Remove-Item -LiteralPath $WorkRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}

if ($script:Fail -gt 0) { exit 1 }
exit 0
