<#
.SYNOPSIS
    Looks for malware in the places where it likes to hide on Windows, and explains what it finds on one page.
.DESCRIPTION
    Reads what starts with Windows, what runs now, what was typed, and whether the protection is on. It changes nothing
    on the PC and never runs what it finds. It only writes in its own folder.
    Ends with 0 for nothing found, 1 for something worth a look, and 2 for an alarm.
.PARAMETER SaveSnapshot
    Remembers what starts with this PC now. Later reports then show what is new. Do this on a day when you trust the PC.
.PARAMETER Demo
    Checks a made-up PC instead of this one, to show what an alarm looks like.
.PARAMETER Open
    Opens the report when it is ready.
.PARAMETER Quiet
    For the daily check: says nothing, unless there is something that was not there the last time.
.EXAMPLE
    .\Check-Startup.ps1 -Demo -Open
#>
[CmdletBinding()]
param([switch]$SaveSnapshot, [switch]$Demo, [switch]$Open, [switch]$Quiet)

$ErrorActionPreference = 'Stop'
foreach ($part in 'Rules', 'Unscramble', 'Read-Windows', 'Read-Running', 'Find-Trail', 'Snapshot', 'Report', 'Daily') { . "$PSScriptRoot\src\$part.ps1" }

function Write-Line ([string]$Text) { if (-not $Quiet) { Write-Host $Text } }

if ($Demo) {
    $reading  = [IO.File]::ReadAllText("$PSScriptRoot\examples\demo-pc.json") | ConvertFrom-Json
    $reading.Time = [datetime]$reading.Time
    $snapshot = "$PSScriptRoot\examples\demo-snapshot.json"
}
else {
    Write-Line 'Reading this PC. This takes up to a minute.'
    $reading  = Read-Windows
    $snapshot = "$PSScriptRoot\snapshot.json"
}

$findings = @(Find-Trouble $reading (Get-DailyCommand $PSScriptRoot))
$changes  = Compare-Snapshot $reading $snapshot

New-Item -ItemType Directory -Force "$PSScriptRoot\reports" | Out-Null
$report = "$PSScriptRoot\reports\$(if ($Demo) { 'demo' } else { $reading.Time.ToString('yyyy-MM-dd HH.mm.ss') }).html"
[IO.File]::WriteAllText($report, (New-Report $reading $findings $changes -Demo:$Demo))

# The same in short. Names come from the PC, so signs that could steer the PowerShell window are taken out.
$alarms = @($findings | Where-Object Level -eq 'Alarm').Count
Write-Line ''
Write-Line "Alarm: $alarms   Look closer: $($findings.Count - $alarms)   Doors to close: $(@($reading.WeakSpots | Where-Object { $_ }).Count)   Read: $(@($reading.Entries).Count) things and $(@($reading.Variables).Count) variables"
foreach ($finding in $findings) { Write-Line "  $($finding.Level): $($finding.Entry.Kind.ToLower()) $($finding.Entry.Name -replace '[\x00-\x1F\x7F-\x9F]', ' ')" }
if ($changes) { Write-Line "Since the snapshot: $($changes.New.Count) new, $($changes.Changed.Count) changed, $($changes.Gone.Count) gone" }
if ($reading.Unread) { Write-Line "Could not read: $(@($reading.Unread).Count). The report says which." }
Write-Line "Report: $report"

if ($SaveSnapshot -and -not $Demo) {
    Save-Snapshot $reading $snapshot
    Write-Line "Snapshot saved: $snapshot"
    if ($findings) { Write-Line 'Look at the findings above first. A snapshot is only useful if the PC was clean when you made it.' }
}
if ($Quiet -and -not $Demo) { Send-News $findings $report "$PSScriptRoot\reports\seen.json" }
if ($Open) { Invoke-Item -LiteralPath $report }
exit $(if ($alarms) { 2 } elseif ($findings) { 1 } else { 0 })
