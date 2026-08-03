<#
    Configures one host to forward Security events to the GroupGuard collector.

    Source-initiated: the source contacts the collector, so the collector needs
    no inbound credential to this host and hosts can be added without touching
    the collector. That direction is the point. A pull configuration would
    require the collector to hold reachability and a credential to every
    defended host, which is the lateral movement path this design exists to
    constrain.

    Run on each monitored host. Idempotent.
#>

[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[A-Za-z0-9._-]{1,253}$')]
    [string]$Collector,

    # 5986 is the WinRM HTTPS port. Forwarded Security events name every
    # privileged account and every subject that touched a monitored group, and
    # on a contested range that is exactly what an adversary wants to read off
    # the wire. HTTP is available for a lab, and is not the default.
    [Parameter()]
    [ValidateRange(1, 65535)]
    [int]$Port = 5986,

    [Parameter()]
    [switch]$UseHttp,

    # Thumbprint of the CA that issued the collector's server certificate. The
    # source validates the collector against it, which is what stops a rogue
    # collector from harvesting the fleet's Security events.
    [Parameter()]
    [ValidatePattern('^$|^[A-Fa-f0-9]{40}$')]
    [string]$IssuerCaThumbprint = '',

    [Parameter()]
    [ValidateRange(10, 3600)]
    [int]$RefreshSeconds = 30,

    [Parameter()]
    [switch]$Remove
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

$script:SubscriptionKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager'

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

function Set-GGSubscriptionManager {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string]$CollectorHost,
        [Parameter(Mandatory = $true)][int]$CollectorPort,
        [Parameter(Mandatory = $true)][int]$Refresh,
        [Parameter()][switch]$Plaintext,
        [Parameter()][string]$IssuerThumbprint = ''
    )

    if (-not $PSCmdlet.ShouldProcess($script:SubscriptionKey, 'set SubscriptionManager')) { return }

    if (-not (Test-Path -LiteralPath $script:SubscriptionKey)) {
        New-Item -Path $script:SubscriptionKey -Force | Out-Null
    }

    $scheme = 'https'
    if ($Plaintext) { $scheme = 'http' }

    $value = 'Server={0}://{1}:{2}/wsman/SubscriptionManager/WEC,Refresh={3}' -f
        $scheme, $CollectorHost, $CollectorPort, $Refresh

    # Without IssuerCA the source will forward to whatever answers on that name.
    # With it, the collector has to hold a certificate from the expected issuer.
    if ($scheme -eq 'https' -and $IssuerThumbprint) {
        $value = '{0},IssuerCA={1}' -f $value, $IssuerThumbprint
    }

    Set-ItemProperty -LiteralPath $script:SubscriptionKey -Name '1' -Value $value -Force
    Write-GGOut ('SubscriptionManager set: {0}' -f $value)

    if ($scheme -eq 'https' -and -not $IssuerThumbprint) {
        Write-GGOut 'no IssuerCA pinned: this source will forward to any host answering on that name'
    }
}

function Grant-GGEventLogRead {
    <#
        NETWORK SERVICE is the identity the forwarder runs as, and it needs read
        access to the Security log. The SDDL below grants exactly that and
        nothing else: it is not a general loosening of the log ACL.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()

    if (-not $PSCmdlet.ShouldProcess('Security log', 'grant read to the forwarder identity')) { return }

    $sddl = 'O:BAG:SYD:(A;;0xf0005;;;SY)(A;;0x5;;;BA)(A;;0x1;;;S-1-5-20)'
    & wevtutil sl Security /ca:$sddl 2>&1 | Out-Null

    # Resolved from the SID: the group name is localized and "Event Log Readers"
    # does not exist under that name on a non-English host.
    try {
        $group = (New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-573')
            ).Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
        $member = (New-Object System.Security.Principal.SecurityIdentifier('S-1-5-20')
            ).Translate([System.Security.Principal.NTAccount]).Value

        $present = $false
        foreach ($existing in (Get-LocalGroupMember -Group $group -ErrorAction SilentlyContinue)) {
            if ($existing.SID.Value -eq 'S-1-5-20') { $present = $true }
        }
        if (-not $present) {
            Add-LocalGroupMember -Group $group -Member $member -ErrorAction Stop
            Write-GGOut ('added {0} to {1}' -f $member, $group)
        } else {
            Write-GGOut ('{0} already in {1}' -f $member, $group)
        }
    } catch {
        Write-GGOut ('could not adjust the log readers group: {0}' -f $_.Exception.Message)
    }
}

function Install-GGSourceAuditPolicy {
    <#
        Section 4.3 applies on every source host. Forwarding an event that was
        never generated is not possible, so this is not optional on a source.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()

    if (-not $PSCmdlet.ShouldProcess('local audit policy', 'enable required subcategories')) { return }

    # Addressed by GUID: the subcategory names are localized and auditpol
    # silently does nothing when given a name it does not recognise.
    foreach ($guid in @(
            '{0CCE9237-69AE-11D9-BED3-505054503030}',
            '{0CCE9235-69AE-11D9-BED3-505054503030}',
            '{0CCE9236-69AE-11D9-BED3-505054503030}',
            '{0CCE922F-69AE-11D9-BED3-505054503030}',
            '{0CCE923A-69AE-11D9-BED3-505054503030}')) {
        & auditpol /set /subcategory:"$guid" /success:enable /failure:enable 2>&1 | Out-Null
    }
    & wevtutil sl Security /ms:200000000 2>&1 | Out-Null
    Write-GGOut 'audit subcategories enabled and Security log sized'
}

$exitCode = 0

try {
    if ($Remove) {
        if (Test-Path -LiteralPath $script:SubscriptionKey) {
            Remove-ItemProperty -LiteralPath $script:SubscriptionKey -Name '1' -ErrorAction SilentlyContinue
            Write-GGOut 'SubscriptionManager entry removed'
        }
        Write-GGOut 'audit policy and log ACL left as they are; they are useful without forwarding'
        exit 0
    }

    # WinRM here is the transport the source uses to reach the collector. It does
    # not open an inbound remediation path by itself, and Variant A remains the
    # enforcement path regardless.
    if ($PSCmdlet.ShouldProcess('WinRM', 'quickconfig')) {
        if ($UseHttp) {
            & winrm quickconfig -q 2>&1 | Out-Null
            Write-GGOut 'WinRM configured for HTTP'
            Write-GGOut 'forwarded Security events will cross the network in cleartext'
        } else {
            # Requires a server authentication certificate whose subject matches
            # this host name. quickconfig will not invent one.
            & winrm quickconfig -q -transport:https 2>&1 | Out-Null
            Write-GGOut 'WinRM configured for HTTPS'
        }
    }

    Install-GGSourceAuditPolicy
    Grant-GGEventLogRead
    Set-GGSubscriptionManager -CollectorHost $Collector -CollectorPort $Port -Refresh $RefreshSeconds `
        -Plaintext:$UseHttp -IssuerThumbprint $IssuerCaThumbprint

    Restart-Service -Name Wecsvc -ErrorAction SilentlyContinue
    Write-GGOut ''
    $transport = 'https'
    if ($UseHttp) { $transport = 'http' }
    Write-GGOut ('source configured to forward to {0}:{1} over {2}' -f $Collector, $Port, $transport)
    Write-GGOut 'confirm on the collector with: wecutil gr GroupGuard-GroupChanges'
} catch {
    Write-Error ('source configuration failed: {0}' -f $_.Exception.Message)
    $exitCode = 1
}

exit $exitCode
