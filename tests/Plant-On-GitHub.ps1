<#
.SYNOPSIS
    Plants a harmless script in the real startup places of a GitHub test machine, and checks that it is found.
.DESCRIPTION
    Only for GitHub's own machines, which are thrown away after each run. It stops anywhere else.
    The planted script would only write one line of text, and nobody signs in to that machine again, so it never runs.
#>
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'This test only runs on a machine of GitHub. It changes real startup settings.' }

$root    = Split-Path $PSScriptRoot
$check   = "$root\Check-Startup.ps1"
$run     = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$command = 'powershell.exe -w hidden -c "iex ([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($env:startup_trail_test)))"'
$code    = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("Write-Output 'hello from the hidden script'"))
$script:wrong = 0

function Test-That ([string]$What, [bool]$Answer) {
    if ($Answer) { Write-Host "  ok   $What" } else { $script:wrong++; Write-Host "  FAIL $What" -ForegroundColor Red }
}
# Runs the checker the way a person would, and gives back its answer and its report.
function Invoke-Check ([switch]$SaveSnapshot) {
    $words = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $check)
    if ($SaveSnapshot) { $words += '-SaveSnapshot' }
    $lines = & powershell.exe $words
    $lines | Out-Host
    $path = ($lines -match '^Report: ')[0] -replace '^Report: ', ''
    [pscustomobject]@{ Code = $LASTEXITCODE; Page = [IO.File]::ReadAllText($path) }
}

Write-Host 'Before'
$before = Invoke-Check -SaveSnapshot
Test-That 'A fresh Windows gives no alarm' ($before.Code -in 0, 1)

Write-Host 'Planted'
if (-not (Test-Path $run)) { New-Item $run -Force | Out-Null }
New-ItemProperty 'HKCU:\Environment' startup_trail_test -Value $code -Force | Out-Null
New-ItemProperty $run 'startup-trail test' -Value $command -Force | Out-Null
$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $command.Substring('powershell.exe '.Length)
Register-ScheduledTask 'startup-trail test' -Action $action -Trigger (New-ScheduledTaskTrigger -AtLogOn) | Out-Null
try {
    Start-Sleep -Seconds 1      # each report is named after its second
    $planted = Invoke-Check
    Test-That 'It ends with 2, the sign for an alarm'      ($planted.Code -eq 2)
    Test-That 'Both the startup entry and the task are in' ([regex]::Matches($planted.Page, '<em>Alarm</em>[^<]*startup-trail test').Count -eq 2)
    Test-That 'It shows the hidden script'                 ($planted.Page -match 'hello from the hidden script')
    Test-That 'All three are listed as new'                ($planted.Page -match '<h4>New \(3\)</h4>')
}
finally {
    Unregister-ScheduledTask 'startup-trail test' -Confirm:$false
    Remove-ItemProperty $run 'startup-trail test'
    Remove-ItemProperty 'HKCU:\Environment' startup_trail_test
}

Write-Host 'After'
Start-Sleep -Seconds 1
$after = Invoke-Check
Test-That 'The alarm is gone again'  ($after.Code -eq $before.Code)
Test-That 'Nothing is new or gone'   ($after.Page -match 'Nothing is different')

Write-Host 'Daily check'
& "$root\Set-DailyCheck.ps1" -On
$task = Get-ScheduledTask 'Startup trail daily check'
Test-That 'It is in the list of scheduled tasks' ($task.Actions[0].Arguments -match 'Check-Startup\.ps1" -Quiet$')
Start-Sleep -Seconds 1
Test-That 'The checker knows its own daily check' ((Invoke-Check).Code -eq $before.Code)
& "$root\Set-DailyCheck.ps1" -Off
Test-That 'It can be turned off again' (-not (Get-ScheduledTask 'Startup trail daily check' -ErrorAction SilentlyContinue))
exit $(if ($script:wrong) { 1 } else { 0 })
