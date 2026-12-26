# For the daily check that Set-DailyCheck.ps1 turns on.

$DailyName = 'Startup trail daily check'

# The exact command of the daily check. The checker leaves out this one command, because it knows it. One other letter, and it is judged.
function Get-DailyCommand ([string]$Root) { "powershell.exe $(Get-DailyWord $Root)" }
function Get-DailyWord ([string]$Root) { "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$Root\Check-Startup.ps1`" -Quiet" }

# What was already reported once. Only fingerprints, like in the snapshot.
function Get-News ($Findings, [string]$Seen) {
    $old = @(if (Test-Path -LiteralPath $Seen) { try { ([IO.File]::ReadAllText($Seen) | ConvertFrom-Json).Seen } catch { Write-Verbose 'Damaged list, so everything counts as new' } })
    # A program gets another number each time it starts, so the number does not count.
    $now = @($Findings | ForEach-Object { [pscustomobject]@{ Finding = $_; Print = Get-Fingerprint "$($_.Level)|$($_.Entry.Kind)|$($_.Entry.Name -replace ' \(number \d+\)$', '')|$($_.Entry.Command)|$($_.Entry.Detail)" } })
    [IO.File]::WriteAllText($Seen, (@{ Seen = @(@($old) + @($now.Print) | Where-Object { $_ } | Select-Object -Unique) } | ConvertTo-Json))
    $now | Where-Object Print -notin $old | ForEach-Object Finding
}

# Shows a normal Windows message, but only if there is something new.
function Send-News ($Findings, [string]$Report, [string]$Seen) {
    $news = @(Get-News $Findings $Seen)
    if (-not $news) { return }
    $alarms = @($news | Where-Object Level -eq 'Alarm').Count
    $title  = if ($alarms) { "Startup trail: $alarms new alarm$(if ($alarms -gt 1) { 's' })" } else { "Startup trail: $($news.Count) new thing$(if ($news.Count -gt 1) { 's' }) to look at" }
    $null = [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
    $null = [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom, ContentType = WindowsRuntime]
    $xml = New-Object Windows.Data.Xml.Dom.XmlDocument
    $xml.LoadXml("<toast><visual><binding template=`"ToastGeneric`"><text>$title</text><text>$([Security.SecurityElement]::Escape(($news[0].Entry.Kind + ': ' + $news[0].Entry.Name -replace '[\x00-\x1F]', ' ')))</text><text>$([Security.SecurityElement]::Escape("The report is in $(Split-Path $Report)"))</text></binding></visual></toast>")
    $app = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
    [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($app).Show((New-Object Windows.UI.Notifications.ToastNotification $xml))
}
