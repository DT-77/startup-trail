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
    if ($Step.Kind -eq 'start') { return "<pre>$(Protect-Text $Step.Text 300)</pre>" }
    '<p class="quiet">{0:n0} letters, not shown. They are not readable code, and they could be a password or a key of yours.</p>' -f $Step.Text.Length
}

function Format-Finding ($Finding) {
    $entry = $Finding.Entry
    $class = if ($Finding.Level -eq 'Alarm') { 'alarm' } else { 'look' }
    $clues = foreach ($clue in $Finding.Clues) { "<li>$(if ($clue.Strong) { '<b>Strong:</b>' } else { 'Weak:' }) $($clue.Says)</li>" }
    $steps = foreach ($step in $Finding.Steps) { "<li><span>$(Protect-Text $step.How)</span>$(Format-Step $step)</li>" }
@"
<article class="$class">
<h3><em>$($Finding.Level)</em> $(Protect-Text $entry.Name 200)</h3>
<p class="quiet">$($entry.Kind) in $(Protect-Text $entry.Place). $(Protect-Text $entry.When).</p>
<h4>Why it is here</h4><ul>$($clues -join '')</ul>
<h4>The trail</h4><ol>$($steps -join '')</ol>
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
    $title  = if ($alarms) { "$alarms $(if ($alarms -eq 1) { 'thing looks' } else { 'things look' }) like hidden malware" }
              elseif ($looks) { "No alarm, but $looks $(if ($looks -eq 1) { 'thing is' } else { 'things are' }) worth a look" }
              else { 'I found no hidden code in the places I read' }
    $advice = if ($alarms) { @'
<section><h2>What to do now</h2><ol>
<li><b>Take the PC off the internet.</b> Turn off Wi-Fi or pull the cable, but leave the PC on. Code in memory is gone after a restart, and so is the proof.</li>
<li><b>Keep this page.</b> Copy it to a USB stick, or take a photo of it.</li>
<li><b>Look at the running programs.</b> This page only reads what starts. <a href="https://github.com/hasherezade/hollows_hunter">Hollows Hunter</a> finds code that hides inside a running program. Download it on another device and bring it over on a USB stick.</li>
<li><b>Then take it out.</b> Delete the startup entry and also the variable it reads, and restart. If you want to be sure, install Windows again.</li>
<li><b>Use another device for your accounts.</b> Change your passwords there, and choose "sign out everywhere". A stolen cookie works without the password.</li>
</ol></section>
'@ }
    $counts = $Reading.Entries | Group-Object Kind | ForEach-Object { "<li>$($_.Count) x $($_.Name.ToLower())</li>" }
    $unread = $Reading.Unread | ForEach-Object { "<li>$(Protect-Text $_ 300)</li>" }
@"
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Startup trail: $title</title>
<style>
body { font: 16px/1.55 "Segoe UI", system-ui, sans-serif; color: #1c2430; background: #fff; max-width: 860px; margin: 0 auto; padding: 32px 20px 60px; }
h1 { font-size: 30px; line-height: 1.2; margin: 4px 0 8px; } h2 { font-size: 21px; margin: 36px 0 10px; } h3 { font-size: 18px; margin: 0 0 4px; overflow-wrap: anywhere; } h4 { font-size: 15px; margin: 16px 0 4px; }
p { margin: 6px 0; } ul, ol { margin: 6px 0; padding-left: 22px; } li { margin: 4px 0; overflow-wrap: anywhere; } a { color: #1a56c4; }
.quiet { color: #56616f; font-size: 14px; } .top { color: #1a56c4; font-weight: 600; margin: 0; }
article { border: 1px solid #d5dce6; border-left: 5px solid #1a56c4; border-radius: 6px; padding: 16px 18px; margin: 14px 0; }
article.look { border-left-color: #a9bfe6; } h3 em { font-style: normal; font-size: 13px; padding: 2px 8px; border-radius: 4px; margin-right: 6px; background: #e8effb; color: #1a56c4; vertical-align: 2px; }
.alarm h3 em { background: #1a56c4; color: #fff; }
pre { font: 13px/1.5 Consolas, monospace; background: #f3f6fb; border-radius: 4px; padding: 8px 10px; margin: 4px 0; white-space: pre-wrap; overflow-wrap: anywhere; }
code { font: 14px Consolas, monospace; background: #f3f6fb; padding: 1px 4px; border-radius: 3px; }
</style></head><body>
<p class="top">Startup trail$(if ($Demo) { ' (demo with a made-up PC)' })</p>
<h1>$title</h1>
<p class="quiet">Read on $($Reading.Time.ToString('d MMMM yyyy, HH:mm', [cultureinfo]::InvariantCulture)). Nothing on the PC was changed, and nothing that was found was run.</p>
$advice
$(if ($Findings) { "<section><h2>What I found</h2>$(@($Findings | ForEach-Object { Format-Finding $_ }) -join "`n")</section>" })
<section><h2>New since the clean day</h2>$(@(Format-Change $Changes) -join "`n")</section>
<section><h2>What I read</h2>
<ul>$($counts -join '')<li>$(@($Reading.Variables).Count) x variable</li></ul>
$(if ($Reading.OtherTasks) { "<p>$($Reading.OtherTasks) more scheduled tasks start a part of Windows and have no command, so there was nothing to follow.</p>" })
$(if ($unread) { "<h4>What I could not read</h4><ul>$($unread -join '')</ul>" })
$(if (-not $Reading.Admin) { '<p>I ran without admin rights, so Windows may have kept some tasks from me. Run PowerShell as administrator to see them all.</p>' })
<p>I did not look at services, browser extensions, what is inside script files, or programs that are running now. A clean page means that these places are clean. It does not mean that the whole PC is.</p>
</section>
</body></html>
"@
}
