<#
    GroupGuard operator GUI. Windows Forms, read plane only.

    This exists because attention is the scarcest resource on a small defending
    team (section 10). It shows the same three things the terminal console
    shows, in a form somebody can glance at from across a desk: what needs a
    person, what the fleet looks like, and what is happening right now.

    SECURITY RULES, all of which are properties of this file and not advice:

    1. This never runs on a defended host. The agent runs as SYSTEM and headless
       by design. An interactive window owned by SYSTEM is an escalation
       primitive, so there is no GUI on the agent side and there will not be
       one. This runs on an operator workstation, in that operator's own user
       context, with no elevation.

    2. Read plane only. The single action it can take is acknowledging an
       interrupt, which writes to the console's own state file and touches no
       host. Every verb that reaches a defended machine stays in the terminal
       console behind -EnableControlPlane, for the reasons in section 12.5.5.

    3. Every value on this screen was chosen by whoever created the account or
       renamed the group, on a host that may already be owned. All of it is
       rendered through ListView items, which are inert text. No WebBrowser
       control, no HTML, no format string built from a record, no path built
       from a record.

    4. It opens no listener and holds no credential. It reads the same pushed
       telemetry the terminal console reads.

    5. It fails visibly. If ingestion stops, the header says so rather than
       leaving a stale screen that looks calm.
#>

[CmdletBinding()]
param(
    [string[]]$Ingest,

    [string]$ConfigPath = 'C:\ProgramData\gg\groupguard.config.json',

    # See the console: the operator's own state belongs in the operator's
    # profile, so the read plane needs no elevation.
    # See the console for both halves of this: $env:LOCALAPPDATA is undefined
    # outside Windows, and a param() default that assigns a variable leaks it
    # into any scope that dot-sources the file.
    [string]$StatePath = (Join-Path (Join-Path $(
                if ([System.Environment]::GetFolderPath('LocalApplicationData')) {
                    [System.Environment]::GetFolderPath('LocalApplicationData')
                } else {
                    [System.IO.Path]::GetTempPath()
                }) 'GroupGuard') 'console-state.json'),

    [int]$RefreshSeconds = 5,

    [string]$ConsolePath = '',

    [string]$Operator = $(if ($env:USERNAME) { $env:USERNAME } elseif ($env:USER) { $env:USER } else { 'unknown' })
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

if (-not $ConsolePath) { $ConsolePath = Join-Path $PSScriptRoot 'GroupGuard-Console.ps1' }
if (-not (Test-Path -LiteralPath $ConsolePath)) {
    throw ('console script not found: {0}' -f $ConsolePath)
}

# Keep what this window was given before the console is dot-sourced.
#
# The console returns early when dot-sourced, so it does not start a second
# console -- but dot-sourcing a script also assigns that script's own param()
# defaults in this scope, and the console declares the same parameter names.
# Its empty $Ingest overwrites the path the operator asked for, and the window
# then reads the default inbox instead and reports itself blind. The defaults
# land after this point, so the values are captured before it.
$script:GuiIngest = $Ingest
$script:GuiConfigFile = $ConfigPath
$script:GuiStateFile = $StatePath
$script:GuiRefreshSeconds = $RefreshSeconds
$script:GuiOperator = $Operator

# The console returns early when dot-sourced, so this brings in the read plane
# without starting a second console.
. $ConsolePath

try {
    Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
    Add-Type -AssemblyName System.Drawing -ErrorAction Stop
} catch {
    throw 'Windows Forms is not available. Use GroupGuard-Console.ps1 for the terminal view.'
}

[System.Windows.Forms.Application]::EnableVisualStyles()

$script:GuiStore = $null
$script:GuiState = $null
$script:GuiConfig = $null
$script:GuiInterrupt = @{}

$script:ColourBackground = [System.Drawing.Color]::FromArgb(24, 26, 30)
$script:ColourPanel = [System.Drawing.Color]::FromArgb(32, 35, 40)
$script:ColourText = [System.Drawing.Color]::FromArgb(222, 226, 230)
$script:ColourMuted = [System.Drawing.Color]::FromArgb(140, 148, 158)
$script:ColourAlert = [System.Drawing.Color]::FromArgb(233, 105, 105)
$script:ColourWarn = [System.Drawing.Color]::FromArgb(226, 178, 92)
$script:ColourOk = [System.Drawing.Color]::FromArgb(126, 190, 130)

function New-GGListView {
    <#
        ListView in Details mode renders every cell as plain text. That is the
        reason this control was chosen over anything that interprets markup.
    #>
    [CmdletBinding()]
    [OutputType([System.Windows.Forms.ListView])]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Constructs a control in memory. Nothing outside this process is touched.')]
    param(
        [Parameter(Mandatory = $true)][object[]]$Column
    )

    $view = New-Object System.Windows.Forms.ListView
    $view.View = [System.Windows.Forms.View]::Details
    $view.FullRowSelect = $true
    $view.GridLines = $false
    $view.HideSelection = $false
    $view.MultiSelect = $false
    $view.BackColor = $script:ColourPanel
    $view.ForeColor = $script:ColourText
    $view.BorderStyle = [System.Windows.Forms.BorderStyle]::None
    $view.Font = New-Object System.Drawing.Font('Consolas', 9)
    $view.Dock = [System.Windows.Forms.DockStyle]::Fill

    foreach ($entry in $Column) {
        [void]$view.Columns.Add([string]$entry.Name, [int]$entry.Width)
    }
    return $view
}

function New-GGLabel {
    [CmdletBinding()]
    [OutputType([System.Windows.Forms.Label])]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Constructs a control in memory. Nothing outside this process is touched.')]
    param(
        # The banner label starts empty and stays empty until there is something
        # to say, so an empty string is a valid caption, not a missing argument.
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text,
        [Parameter()][int]$Size = 9,
        [Parameter()][switch]$Bold
    )

    $label = New-Object System.Windows.Forms.Label
    $label.Text = $Text
    $label.AutoSize = $false
    $label.ForeColor = $script:ColourMuted
    $label.BackColor = $script:ColourBackground
    $style = [System.Drawing.FontStyle]::Regular
    if ($Bold) { $style = [System.Drawing.FontStyle]::Bold }
    $label.Font = New-Object System.Drawing.Font('Consolas', $Size, $style)
    return $label
}

function Add-GGRow {
    <#
        Values reach the control only through ListViewItem text properties.
        Nothing is concatenated into a format string, so a record containing
        braces or markup renders as the literal characters it contains.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][System.Windows.Forms.ListView]$View,
        # An empty cell is ordinary: a host with no note, a record with no
        # subject, a result field the agent did not fill. A mandatory string
        # array rejects empty elements unless told otherwise, which turned every
        # such row into a failed refresh.
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][AllowEmptyString()][string[]]$Cell,
        [Parameter()][AllowNull()][object]$Colour = $null,
        [Parameter()][AllowNull()][object]$Tag = $null
    )

    $item = New-Object System.Windows.Forms.ListViewItem($Cell[0])
    for ($index = 1; $index -lt $Cell.Count; $index++) {
        [void]$item.SubItems.Add($Cell[$index])
    }
    if ($null -ne $Colour) { $item.ForeColor = $Colour }
    if ($null -ne $Tag) { $item.Tag = $Tag }
    [void]$View.Items.Add($item)
}

function Get-GGStateColour {
    [CmdletBinding()]
    [OutputType([System.Drawing.Color])]
    param(
        # A row whose state has not been computed yet is a colour question, not
        # a reason to take the window down mid-refresh.
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$State
    )

    switch ($State) {
        'STALE'    { return $script:ColourAlert }
        'DEGRADED' { return $script:ColourWarn }
        'DRIFT'    { return $script:ColourWarn }
        default    { return $script:ColourOk }
    }
}

# ---------------------------------------------------------------------------
# Layout
# ---------------------------------------------------------------------------

$form = New-Object System.Windows.Forms.Form
$form.Text = 'GroupGuard'
$form.Size = New-Object System.Drawing.Size(1280, 800)
$form.MinimumSize = New-Object System.Drawing.Size(900, 600)
$form.BackColor = $script:ColourBackground
$form.StartPosition = [System.Windows.Forms.FormStartPosition]::CenterScreen

$header = New-GGLabel -Text 'starting' -Size 10 -Bold
$header.Dock = [System.Windows.Forms.DockStyle]::Top
$header.Height = 28
$header.ForeColor = $script:ColourText
$header.Padding = New-Object System.Windows.Forms.Padding(8, 6, 0, 0)

$banner = New-GGLabel -Text '' -Size 9 -Bold
$banner.Dock = [System.Windows.Forms.DockStyle]::Top
$banner.Height = 0
$banner.ForeColor = $script:ColourAlert
$banner.Padding = New-Object System.Windows.Forms.Padding(8, 2, 0, 0)

$footer = New-GGLabel -Text 'read plane only. Control verbs are in GroupGuard-Console.ps1 -EnableControlPlane.' -Size 8
$footer.Dock = [System.Windows.Forms.DockStyle]::Bottom
$footer.Height = 22
$footer.Padding = New-Object System.Windows.Forms.Padding(8, 4, 0, 0)

$split = New-Object System.Windows.Forms.SplitContainer
$split.Dock = [System.Windows.Forms.DockStyle]::Fill
$split.Orientation = [System.Windows.Forms.Orientation]::Vertical
$split.SplitterDistance = 520
$split.BackColor = $script:ColourBackground

$rightSplit = New-Object System.Windows.Forms.SplitContainer
$rightSplit.Dock = [System.Windows.Forms.DockStyle]::Fill
$rightSplit.Orientation = [System.Windows.Forms.Orientation]::Horizontal
$rightSplit.BackColor = $script:ColourBackground

$fleetView = New-GGListView -Column @(
    @{ Name = 'HOST'; Width = 110 }, @{ Name = 'STATE'; Width = 70 },
    @{ Name = 'MODE'; Width = 70 },  @{ Name = 'HB'; Width = 60 },
    @{ Name = 'DET'; Width = 45 },   @{ Name = 'REM'; Width = 45 },
    @{ Name = 'FAIL'; Width = 45 },  @{ Name = 'OPEN'; Width = 50 },
    @{ Name = 'NOTE'; Width = 320 })

$interruptView = New-GGListView -Column @(
    @{ Name = 'HOST'; Width = 100 }, @{ Name = 'CONDITION'; Width = 160 },
    @{ Name = 'SUBJECT'; Width = 260 }, @{ Name = 'AT'; Width = 60 },
    @{ Name = 'N'; Width = 40 }, @{ Name = 'WHAT TO DO'; Width = 520 })

$feedView = New-GGListView -Column @(
    @{ Name = 'TIME'; Width = 80 }, @{ Name = 'HOST'; Width = 100 },
    @{ Name = 'GROUP'; Width = 170 }, @{ Name = 'MEMBER'; Width = 220 },
    @{ Name = 'BY'; Width = 220 }, @{ Name = 'RESULT'; Width = 200 })

$fleetPanel = New-Object System.Windows.Forms.Panel
$fleetPanel.Dock = [System.Windows.Forms.DockStyle]::Fill
$fleetPanel.BackColor = $script:ColourBackground
$fleetLabel = New-GGLabel -Text ' FLEET' -Bold
$fleetLabel.Dock = [System.Windows.Forms.DockStyle]::Top
$fleetLabel.Height = 20
$fleetPanel.Controls.Add($fleetView)
$fleetPanel.Controls.Add($fleetLabel)

$interruptPanel = New-Object System.Windows.Forms.Panel
$interruptPanel.Dock = [System.Windows.Forms.DockStyle]::Fill
$interruptPanel.BackColor = $script:ColourBackground
$interruptLabel = New-GGLabel -Text ' NEEDS YOU' -Bold
$interruptLabel.Dock = [System.Windows.Forms.DockStyle]::Top
$interruptLabel.Height = 20
$interruptLabel.ForeColor = $script:ColourAlert

$ackButton = New-Object System.Windows.Forms.Button
$ackButton.Text = 'Acknowledge selected'
$ackButton.Dock = [System.Windows.Forms.DockStyle]::Bottom
$ackButton.Height = 26
$ackButton.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
$ackButton.BackColor = $script:ColourPanel
$ackButton.ForeColor = $script:ColourText
$ackButton.Font = New-Object System.Drawing.Font('Consolas', 9)

$interruptPanel.Controls.Add($interruptView)
$interruptPanel.Controls.Add($ackButton)
$interruptPanel.Controls.Add($interruptLabel)

$feedPanel = New-Object System.Windows.Forms.Panel
$feedPanel.Dock = [System.Windows.Forms.DockStyle]::Fill
$feedPanel.BackColor = $script:ColourBackground
$feedLabel = New-GGLabel -Text ' HANDLED' -Bold
$feedLabel.Dock = [System.Windows.Forms.DockStyle]::Top
$feedLabel.Height = 20
$feedPanel.Controls.Add($feedView)
$feedPanel.Controls.Add($feedLabel)

$split.Panel1.Controls.Add($fleetPanel)
$split.Panel2.Controls.Add($rightSplit)
$rightSplit.Panel1.Controls.Add($interruptPanel)
$rightSplit.Panel2.Controls.Add($feedPanel)

$form.Controls.Add($split)
$form.Controls.Add($banner)
$form.Controls.Add($header)
$form.Controls.Add($footer)

# ---------------------------------------------------------------------------
# Refresh
# ---------------------------------------------------------------------------

function Update-GGGui {
    [CmdletBinding()]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Redraws the window from pushed telemetry. It reaches no host, and prompting on a five-second timer would make the view unusable.')]
    param()

    [void](Update-GGIngest -Store $script:GuiStore -State $script:GuiState `
        -Config $script:GuiConfig -SourcePath $script:GuiConfig.IngestPath)
    Remove-GGExpiredRecord -Store $script:GuiStore -RetentionHours $script:GuiConfig.RetentionHours -Confirm:$false

    $fleet = @(Get-GGFleetState -Store $script:GuiStore -Config $script:GuiConfig -InterruptTable @{})
    $script:GuiInterrupt = Get-GGInterruptTable -Store $script:GuiStore -State $script:GuiState -FleetRow $fleet
    $fleet = @(Get-GGFleetState -Store $script:GuiStore -Config $script:GuiConfig -InterruptTable $script:GuiInterrupt)
    $view = Get-GGInterruptView -Table $script:GuiInterrupt -Config $script:GuiConfig

    $fleetView.BeginUpdate()
    $fleetView.Items.Clear()
    foreach ($row in $fleet) {
        $age = '-'
        if ($null -ne $row.AgeSeconds) { $age = Format-GGAge -Seconds $row.AgeSeconds }
        $note = [string]$row.Note
        if ($row.Skewed) { $note = ('clock skew, ' + $note).TrimEnd(', ') }
        Add-GGRow -View $fleetView -Colour (Get-GGStateColour -State $row.State) -Cell @(
            [string]$row.Host, (Get-GGStateCode -State $row.State), [string]$row.Mode, $age,
            [string]$row.Detected, [string]$row.Removed, [string]$row.Failed, [string]$row.Open, $note)
    }
    $fleetView.EndUpdate()

    $interruptView.BeginUpdate()
    $interruptView.Items.Clear()
    foreach ($entry in $view.Open) {
        $subject = ''
        if ($entry.MemberSid) { $subject = Get-GGShortSid $entry.MemberSid }
        if ($entry.GroupName) { $subject = ('{0} -> {1}' -f $subject, $entry.GroupName).Trim() }
        $count = ''
        if ($entry.Count -gt 1) { $count = [string]$entry.Count }
        Add-GGRow -View $interruptView -Colour $script:ColourAlert -Tag $entry.Key -Cell @(
            [string]$entry.Host, [string]$entry.Class, $subject,
            $entry.Latest.ToLocalTime().ToString('HH:mm'), $count, [string]$entry.Instruction)
    }
    $interruptView.EndUpdate()

    $feedView.BeginUpdate()
    $feedView.Items.Clear()
    foreach ($record in (Get-GGFeedEntry -Store $script:GuiStore -Limit 200)) {
        Add-GGRow -View $feedView -Cell @(
            $record.gg_ts.ToLocalTime().ToString('HH:mm:ss'),
            [string]$record.host,
            [string](Get-GGField -Record $record -Name 'groupName'),
            (Get-GGShortSid ([string](Get-GGField -Record $record -Name 'memberSid'))),
            (Get-GGShortSid ([string](Get-GGField -Record $record -Name 'subjectSid'))),
            [string](Get-GGField -Record $record -Name 'result'))
    }
    $feedView.EndUpdate()

    $sourceOk = @($script:GuiStore.Source.Values | Where-Object { $_ -eq 'ok' }).Count
    $header.Text = ' GroupGuard   fleet {0}   needs you {1}   ingest {2}/{3}   {4}' -f
        $fleet.Count, $view.Open.Count, $sourceOk, $script:GuiStore.Source.Count,
        ([datetime]::Now.ToString('HH:mm:ss'))

    # A GUI that quietly stops updating is worse than no GUI: it looks calm.
    if ([bool]$script:GuiStore.Blind) {
        # Name the paths that failed. "No source readable" sends the operator
        # looking for a permission problem when the usual answer is that the
        # window is reading a different path than they think.
        $failed = @($script:GuiStore.Source.Keys | Where-Object { $script:GuiStore.Source[$_] -ne 'ok' })
        if ($failed.Count -eq 0) { $failed = @($script:GuiConfig.IngestPath) }
        $banner.Text = ' CONSOLE IS BLIND: cannot read {0}. Everything below is last known, not current.' -f ($failed -join ', ')
        $banner.Height = 22
    } elseif ($view.CeilingReached) {
        $banner.Text = ' FLEET UNDER SUSTAINED ATTACK: {0} conditions in 15 minutes. Every one is listed, none dropped.' -f $view.RecentCount
        $banner.Height = 22
    } else {
        $banner.Text = ''
        $banner.Height = 0
    }

    Export-GGConsoleState -State $script:GuiState -FilePath $script:GuiStateFile -Confirm:$false
}

$ackButton.Add_Click({
    if ($interruptView.SelectedItems.Count -eq 0) { return }
    $key = [string]$interruptView.SelectedItems[0].Tag
    if (-not $key) { return }

    # Console-local. It records who stopped looking at this and when, and
    # reaches no host.
    $script:GuiState.Ack[$key] = [datetime]::UtcNow.ToString('o')
    Export-GGConsoleState -State $script:GuiState -FilePath $script:GuiStateFile -Confirm:$false
    Update-GGGui
})

$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = [math]::Max(1, $script:GuiRefreshSeconds) * 1000
$timer.Add_Tick({
    try {
        Update-GGGui
    } catch {
        $banner.Text = ' refresh failed: {0}' -f $_.Exception.Message
        $banner.Height = 22
    }
})

$form.Add_Shown({
    try {
        Update-GGGui
    } catch {
        $banner.Text = ' first read failed: {0}' -f $_.Exception.Message
        $banner.Height = 22
    }
    $timer.Start()
})

$form.Add_FormClosed({ $timer.Stop() })

try {
    $script:GuiConfig = Get-GGConsoleConfig -FilePath $script:GuiConfigFile
    if ($script:GuiIngest) { $script:GuiConfig.IngestPath = $script:GuiIngest }
    $script:GuiConfig.RefreshSeconds = $script:GuiRefreshSeconds

    $script:GuiState = Import-GGConsoleState -FilePath $script:GuiStateFile
    $script:GuiStore = Get-GGStore
    $script:GuiStore['Blind'] = $false

    [void]$script:GuiOperator
    [void][System.Windows.Forms.Application]::Run($form)
} catch {
    Write-Error ('GUI failed: {0}' -f $_.Exception.Message)
    exit 1
}

exit 0
