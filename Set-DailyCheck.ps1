<#
.SYNOPSIS
    Turns the automatic check on or off. It runs every day, and only shows a message if something is new.
.EXAMPLE
    .\Set-DailyCheck.ps1 -On
.EXAMPLE
    .\Set-DailyCheck.ps1 -Off
#>
[CmdletBinding()]
param([switch]$On, [switch]$Off, [string]$At = '12:30')

$ErrorActionPreference = 'Stop'
foreach ($part in 'Snapshot', 'Daily') { . "$PSScriptRoot\src\$part.ps1" }

if ($On) {
    $me      = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $action  = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument (Get-DailyWord $PSScriptRoot)
    $daily   = New-ScheduledTaskTrigger -Daily -At $At
    # Without a missed-start setting, a laptop that sleeps at that time would never be checked.
    $rules   = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 15)
    Register-ScheduledTask $DailyName -Action $action -Trigger $daily -Settings $rules -User $me -Description 'Looks for malware and shows a message if something is new.' -Force | Out-Null
    Write-Host "On. It runs every day at $At, or as soon as the PC is on again. Turn it off with .\Set-DailyCheck.ps1 -Off"
}
elseif ($Off) {
    if (Get-ScheduledTask $DailyName -ErrorAction SilentlyContinue) { Unregister-ScheduledTask $DailyName -Confirm:$false }
    Write-Host 'Off. The reports and the snapshot are still in the folder.'
}
else {
    Write-Host "The daily check is $(if (Get-ScheduledTask $DailyName -ErrorAction SilentlyContinue) { 'on' } else { 'off' }). Change it with -On or -Off."
}
