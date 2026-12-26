<#
.SYNOPSIS
    Finds scripts that hide in Windows and start with it. Follows each one to its code and explains it on one page.
.DESCRIPTION
    Reads the startup entries, scheduled tasks and environment variables. It changes nothing on the PC and never runs
    what it finds. It only writes its report, and a snapshot if you ask for one, in its own folder.
    Ends with 0 for nothing found, 1 for something worth a look, and 2 for an alarm.
.PARAMETER SaveSnapshot
    Remembers how this PC looks now. Later reports then show what is new. Do this on a day when you trust the PC.
.PARAMETER Demo
    Checks a made-up PC instead of this one, to show what an alarm looks like.
.PARAMETER Open
    Opens the report when it is ready.
.EXAMPLE
    .\Check-Startup.ps1 -Demo -Open
#>
[CmdletBinding()]
param([switch]$SaveSnapshot, [switch]$Demo, [switch]$Open)

$ErrorActionPreference = 'Stop'
foreach ($part in 'Read-Windows', 'Unscramble', 'Find-Trail', 'Snapshot', 'Report') { . "$PSScriptRoot\src\$part.ps1" }

if ($Demo) {
    $reading  = [IO.File]::ReadAllText("$PSScriptRoot\examples\demo-pc.json") | ConvertFrom-Json
    $reading.Time = [datetime]$reading.Time
    $snapshot = "$PSScriptRoot\examples\demo-snapshot.json"
}
else {
    Write-Host 'Reading what starts with Windows. This takes a few seconds.'
    $reading  = Read-Windows
    $snapshot = "$PSScriptRoot\snapshot.json"
}

$findings = @(Find-Trouble $reading)
$changes  = Compare-Snapshot $reading $snapshot

New-Item -ItemType Directory -Force "$PSScriptRoot\reports" | Out-Null
$report = "$PSScriptRoot\reports\$(if ($Demo) { 'demo' } else { $reading.Time.ToString('yyyy-MM-dd HH.mm.ss') }).html"
[IO.File]::WriteAllText($report, (New-Report $reading $findings $changes -Demo:$Demo))

# The same in short. Names come from the PC, so signs that could steer the PowerShell window are taken out.
$alarms = @($findings | Where-Object Level -eq 'Alarm').Count
Write-Host ''
Write-Host "Alarm: $alarms   Look closer: $($findings.Count - $alarms)   Read: $(@($reading.Entries).Count) startup commands and $(@($reading.Variables).Count) variables"
foreach ($finding in $findings) { Write-Host "  $($finding.Level): $($finding.Entry.Kind.ToLower()) $($finding.Entry.Name -replace '[\x00-\x1F\x7F-\x9F]', ' ')" }
if ($changes) { Write-Host "Since the snapshot: $($changes.New.Count) new, $($changes.Changed.Count) changed, $($changes.Gone.Count) gone" }
if ($reading.Unread) { Write-Host "Could not read: $(@($reading.Unread).Count). The report says which." }
Write-Host "Report: $report"

if ($SaveSnapshot -and -not $Demo) {
    Save-Snapshot $reading $snapshot
    Write-Host "Snapshot saved: $snapshot"
    if ($findings) { Write-Host 'Look at the findings above first. A snapshot is only useful if the PC was clean when you made it.' }
}
if ($Open) { Invoke-Item -LiteralPath $report }
exit $(if ($alarms) { 2 } elseif ($findings) { 1 } else { 0 })
