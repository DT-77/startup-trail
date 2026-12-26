# Writes the one-page report. Everything from the PC goes through Protect-Text first, because malware could put web code in a name.

function Protect-Text ([string]$Text, [int]$Most = 700) {
    $cut  = $Text.Length -gt $Most
    if ($cut) { $Text = $Text.Substring(0, $Most) }
    $Text = $Text -replace '[\x00-\x08\x0B-\x1F\x7F]', ' '
    $Text = $Text -replace '\bhttp(s?)(?=:)', 'hxxp$1'      # so that nobody opens the address by accident
    [Net.WebUtility]::HtmlEncode($Text) + $(if ($cut) { ' <i>(cut off here)</i>' })
}

# The text of a step, or the reason why it is not shown.
function Format-Step ($Step) {
    if ($Step.Program) { return '<p class="quiet">A Windows program. It is not shown or saved.</p>' }
    if ($Step.Code -and -not $Step.Locked) { return "<pre>$(Protect-Text $Step.Text)</pre>" }
    if ($Step.Kind -in 'start', 'file') { return "<pre>$(Protect-Text $Step.Text 300)</pre>" }
    '<p class="quiet">{0:n0} letters, not shown. They are not readable code, and they could be a password or a key of yours.</p>' -f $Step.Text.Length
}

function Format-Clue ($Clue) {
    $page = "https://attack.mitre.org/techniques/$($Clue.attack -replace '\.', '/')/"
    "<li>$(if ($Clue.strong) { '<b>Strong:</b>' } else { 'Weak:' }) $($Clue.says) <small><a href=`"$page`">$($Clue.attack)</a></small></li>"
}

function Format-Finding ($Finding) {
    $entry  = $Finding.Entry
    $class  = if ($Finding.Level -eq 'Alarm') { 'alarm' } else { 'look' }
    $signed = @{ yes = 'signed by a known maker'; no = 'not signed'; broken = 'signature broken' }[[string]$entry.Signed]
    $file   = if ($entry.Path) { "<p class=`"quiet`">File: $(Protect-Text $entry.Path 300)$(if ($signed) { ", $signed" })</p>" }
    $body   = if ($entry.Detail) { "<p>$(Protect-Text $entry.Detail)</p>" }
              else { "<h4>The trail</h4><ol>$(@($Finding.Steps | ForEach-Object { "<li><span>$(Protect-Text $_.How 300)</span>$(Format-Step $_)</li>" }) -join '')</ol>" }
@"
<article class="$class">
<h3><em>$($Finding.Level)</em> $(Protect-Text $entry.Name 200)</h3>
<p class="quiet">$($entry.Kind)$(if ($entry.Kind -ne 'Running program') { " in $(Protect-Text $entry.Place 300)" }). $(Protect-Text $entry.When).</p>$file
<h4>Why it is here</h4><ul>$(@($Finding.Clues | ForEach-Object { Format-Clue $_ }) -join '')</ul>
$body
</article>
"@
}

function Format-Change ($Changes) {
    if (-not $Changes) {
        return '<p>There is no snapshot yet. On a day when you trust this PC, run <code>.\Check-Startup.ps1 -SaveSnapshot</code>. After that, this part shows only what is new.</p>'
    }
    "<p>Compared with the snapshot of $($Changes.Made.ToString('d MMMM yyyy, HH:mm', [cultureinfo]::InvariantCulture)).</p>"
    if (-not $Changes.SameRight) { '<p>One of the two was made with admin rights and the other without. Windows shows more to an admin, so some of this may not be new.</p>' }
    if (-not ($Changes.New + $Changes.Changed + $Changes.Gone)) { return '<p>Nothing is different.</p>' }
    foreach ($group in 'New', 'Changed', 'Gone') {
        $items = @($Changes.$group)
        if (-not $items) { continue }
        "<h4>$group ($($items.Count))</h4><ul>$(@($items | Select-Object -First 100 | ForEach-Object { "<li>$(Protect-Text $_ 300)</li>" }) -join '')</ul>"
        if ($items.Count -gt 100) { "<p class=`"quiet`">And $($items.Count - 100) more.</p>" }
    }
}

function New-Report ($Reading, $Findings, $Changes, [switch]$Demo) {
    $alarms = @($Findings | Where-Object Level -eq 'Alarm').Count
    $looks  = @($Findings).Count - $alarms
    $title  = if ($alarms) { "$alarms $(if ($alarms -eq 1) { 'thing looks' } else { 'things look' }) like malware" }
              elseif ($looks) { "No alarm, but $looks $(if ($looks -eq 1) { 'thing is' } else { 'things are' }) worth a look" }
              else { 'I found nothing suspicious in the places I read' }
    $advice = if ($alarms) { @'
<section><h2>What to do now</h2><ol>
<li><b>Look at each alarm first.</b> If it is something that you set up yourself, you can stop here.</li>
<li><b>Take the PC off the internet.</b> Turn off Wi-Fi or pull the cable, but leave the PC on. Code in memory is gone after a restart, and so is the proof.</li>
<li><b>Keep this page.</b> Copy it to a USB stick, or take a photo of it.</li>
<li><b>Look deeper.</b> <a href="https://github.com/hasherezade/hollows_hunter">Hollows Hunter</a> finds code that hides inside a running program. Download it on another device and bring it over on a USB stick.</li>
<li><b>Then take it out.</b> Delete the entry and the file or variable behind it, and restart. If you want to be sure, install Windows again.</li>
<li><b>Use another device for your accounts.</b> Change your passwords there, and choose "sign out everywhere". A stolen cookie works without the password.</li>
</ol></section>
'@ }
    $spots  = $Reading.WeakSpots | Where-Object { $_ } | ForEach-Object {
        $cve = if ($_.Cve) { " <small><a href=`"https://www.cve.org/CVERecord?id=$($_.Cve)`">$($_.Cve)</a>$(if ($_.Exploited) { ', used in real attacks' })</small>" }
        "<li><b>$(Protect-Text $_.Name 100)</b>: $(Protect-Text $_.Text 400)$cve</li>"
    }
    $counts = $Reading.Entries | Group-Object Kind | ForEach-Object { "<li>$($_.Count) x $($_.Name.Substring(0, 1).ToLower() + $_.Name.Substring(1))</li>" }
    $unread = $Reading.Unread | ForEach-Object { "<li>$(Protect-Text $_ 300)</li>" }
@"
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Startup trail: $title</title>
<style>
$([IO.File]::ReadAllText("$PSScriptRoot\..\rules\page.css"))
</style></head><body>
<p class="top">Startup trail$(if ($Demo) { ' (demo with a made-up PC)' })</p>
<h1>$title</h1>
<p class="quiet">Read on $($Reading.Time.ToString('d MMMM yyyy, HH:mm', [cultureinfo]::InvariantCulture)). Nothing on the PC was changed, and nothing that was found was run.</p>
$advice
$(if ($Findings) { "<section><h2>What I found</h2>$(@($Findings | ForEach-Object { Format-Finding $_ }) -join "`n")</section>" })
$(if ($spots) { "<section><h2>Doors to close</h2><p>This is not malware. It is old software that lets malware in.</p><ul>$($spots -join '')</ul></section>" })
<section><h2>New since the clean day</h2>$(@(Format-Change $Changes) -join "`n")</section>
<section><h2>What I read</h2>
<ul>$($counts -join '')<li>$(@($Reading.Variables).Count) x variable</li></ul>
$(if ($Reading.OtherTasks) { "<p>$($Reading.OtherTasks) more scheduled tasks start a part of Windows and have no command, so there was nothing to follow.</p>" })
$(if ($unread) { "<h4>What I could not read</h4><ul>$($unread -join '')</ul>" })
$(if (-not $Reading.Admin) { '<p>I ran without admin rights, so Windows kept some things from me. Run PowerShell as administrator to see them all.</p>' })
<p>I trust files that only an administrator can change, and files that a known maker signed. I did not look at browser extensions or into the memory of running programs. A clean page means that I found nothing. It does not mean that there is nothing.</p>
</section>
</body></html>
"@
}
