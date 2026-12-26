# Follows a command to the code behind it, and judges what it finds. The list of clues is in rules\clues.json.

# The variables that a text asks for, in the order it asks for them. Only the ones that are kept in the registry.
function Find-Variable ([string]$Text, $Variables) {
    $ways = @(
        '%([^%\s"'']{1,100})%'                                  # %boot%
        '!([\w.-]{1,100})!'                                     # !boot!
        '\$\{env:([^}]{1,100})\}'                               # ${env:boot}
        'env:\\?([\w*?]{1,100})'                                # $env:boot, env:\bo*
        'GetEnvironmentVariable\(\s*["'']([^"'']{1,100})'       # [Environment]::GetEnvironmentVariable('boot')
        'hkcu:\\environment["'')\s]*\.?(?:-n[a-z]*\s+)?["'']?([\w*?]{1,100})'      # (gp HKCU:\Environment).boot
    ) -join '|'
    foreach ($match in Find-All $Text $ways) {
        $name = @($match.Groups | Select-Object -Skip 1 | Where-Object Success)[0].Value
        if ($name.Trim('*', '?')) { $Variables | Where-Object Name -like ($name -replace '\[', '`[') }
    }
}

function New-Step ([string]$Kind, [string]$How, [string]$Text, [bool]$Code = $true, [bool]$Program = $false, $Names = @(), [int]$From = -1) {
    [pscustomobject]@{ Kind = $Kind; How = $How; Text = $Text; Code = $Code; Program = $Program; Locked = $false; Names = $Names; From = $From }
}

# The whole way from a command to its code. Each step is a text, and says how we got there.
function Get-Trail ([string]$Text, $Variables, [string]$Start, [string]$ScriptPath, [string]$Script) {
    $steps = New-Object Collections.Generic.List[object]
    $seen  = @{ $Text = $true }
    $hints = $Text
    $steps.Add((New-Step 'start' $Start $Text))
    if ($Script) {
        $steps.Add((New-Step 'file' "Opens the script $ScriptPath" $Script))
        $hints += "`n$Script"
    }

    for ($i = 0; $i -lt $steps.Count -and $steps.Count -lt 60; $i++) {
        $step  = $steps[$i]
        $plain = Get-PlainForm $step.Text
        $next  = New-Object Collections.Generic.List[object]

        $asked = @(Find-Variable $plain $Variables)
        foreach ($variable in $asked) {
            $next.Add(@{ Kind = 'variable'; How = "Reads the variable $($variable.Name)"; Text = $variable.Value; Names = @("$($variable.Place)|$($variable.Name)") })
        }
        # Some malware cuts its code into pieces and keeps each piece in a variable of its own.
        if ($asked.Count -gt 1) {
            $next.Add(@{ Kind = 'variable'; How = "Puts $($asked.Count) variables together"; Text = -join $asked.Value; Names = @($asked | ForEach-Object { "$($_.Place)|$($_.Name)" }) })
        }
        $opened = @(Open-Layer $step.Text $hints)
        foreach ($layer in $opened) {
            $next.Add(@{ Kind = 'layer'; How = "Unscrambled ($($layer.How))"; Text = $layer.Text; Program = $layer.Program; Names = @() })
        }
        $step.Locked = -not $opened -and (Test-Scrambled $step.Text)

        foreach ($new in $next) {
            if ($seen[$new.Text] -and -not $new.Program) { continue }
            $seen[$new.Text] = $true
            $hints += "`n$($new.Text)"
            $steps.Add((New-Step $new.Kind $new.How $new.Text (Test-Code $new.Text) ([bool]$new.Program) $new.Names $i))
        }
    }
    $steps.ToArray()
}

# The variables that hold code, or that something came out of that is code. PATH does not count, even if a hidden script uses it.
function Get-Holder ($Steps) {
    $holds = @{}
    for ($i = 0; $i -lt $Steps.Count; $i++) {
        $step = $Steps[$i]
        if ($step.Kind -eq 'variable' -and ($step.Code -or $step.Program -or $step.Locked)) { $holds[$i] = $step }
        if ($step.Kind -eq 'layer' -and ($step.Code -or $step.Program)) {
            for ($up = $step.From; $up -ge 0; $up = $Steps[$up].From) { if ($Steps[$up].Kind -eq 'variable') { $holds[$up] = $Steps[$up] } }
        }
    }
    $holds.Values
}

# What the name, the folder and the signature of a file say.
function Get-FileClue ($Entry) {
    $path = $Entry.Path
    $odd  = $Rules.folders.windows
    if ($Entry.ScriptPath -and $Entry.ScriptPath -ne $path -and (Test-Pattern $Entry.ScriptPath $odd)) { 'folder' }
    if (-not $path) { return }
    $name    = ($path -split '\\')[-1]
    $known   = $Entry.Signed -eq 'yes'
    $clicked = $Entry.Kind -in 'Shortcut', 'Typed command'
    # A click may open any document from Downloads. What starts by itself is odd there, whatever its ending is.
    $counts  = -not $clicked -or $name -match '\.(exe|com|scr|pif|bat|cmd|vb[se]|jse?|wsf|hta|ps1|msi|dll|cpl)$'
    if ($counts -and (Test-Pattern $path $odd)) { if ($known) { 'folder-signed' } else { 'folder' } }
    if ($Entry.Signed -eq 'no')     { if ($clicked -or $Entry.Kind -eq 'Running program') { 'unsigned' } else { 'unsigned-start' } }
    if ($Entry.Signed -eq 'broken') { 'broken' }
    if (-not $known -and $name -match $Rules.windowsNames -and $path -notmatch '^[a-z]:\\windows\\((system32|syswow64|winsxs)\\|explorer\.exe$)') { 'lookalike' }
    if ($name -match '\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|mp[34]|zip|csv)\s*\.(exe|com|scr|pif|bat|cmd|vbs|js|hta|lnk)$') { 'double' }
    if ($Entry.Online -and $name -match $Rules.neverOnline) { 'odd-online' }
    if ($Entry.Online -and $Entry.Signed -in 'no', 'broken') { 'online' }
}

# Which clues are on this trail. Text that is not code is left out, so that a web address in a setting does not count.
function Get-Clue ($Steps, $Entry) {
    $code    = (@($Steps | Where-Object Code | ForEach-Object { Get-PlainForm $_.Text }) -join "`n")
    $layers  = @($Steps | Where-Object { $_.Kind -eq 'layer' -and ($_.Code -or $_.Program) })
    $locked  = @($Steps | Where-Object { $_.Locked -and $_.Kind -ne 'file' })      # real scripts often carry a picture or a certificate
    $facts   = @(@($Entry.Facts) + @(Get-FileClue $Entry) | Where-Object { $_ })

    foreach ($clue in $ClueList) {
        $there = switch ($clue.id) {
            'variable'  { @(Get-Holder $Steps).Count -gt 0 }
            'scrambled' { $layers.Count -gt 0 -or $locked.Count -gt 0 }
            'program'   { @($Steps | Where-Object Program).Count -gt 0 }
            default     { $clue.id -in $facts -or ($clue.pattern -and (Test-Pattern $code $clue.pattern)) }
        }
        if ($there) { $clue }
    }
}

# Two strong clues are an alarm, and so is one that is odd enough alone. One strong clue, or two weak ones, are worth a look.
function Get-Level ($Clues, [string]$Kind) {
    $strong = @($Clues | Where-Object strong)
    $weak   = @($Clues | Where-Object { -not $_.strong })
    $alone  = @($Clues | Where-Object alone)
    # Nobody types a download into the Run box or the address bar of Explorer. Fake "I am not a robot" pages make people paste one there.
    if ($Kind -eq 'Typed command' -and ($strong | Where-Object id -notin 'folder', 'double')) { return 'Alarm' }
    # In a PowerShell window it is normal to download, and many good programs are installed with a line that downloads and runs a script.
    if ($Kind -eq 'PowerShell history') {
        $weak  = @()
        $alone = @($alone | Where-Object id -eq 'robot')      # people who learn about security type back doors themselves
        if (-not ($strong | Where-Object id -notin 'download', 'runs-text')) { return $(if ($strong.Count -eq 2) { 'Look closer' } else { 'Normal' }) }
    }
    if ($alone -or $strong.Count -ge 2) { 'Alarm' } elseif ($strong.Count -eq 1 -or $weak.Count -ge 2) { 'Look closer' } else { 'Normal' }
}

# Judges everything that was read. Gives back only what is worth a person's time.
function Find-Trouble ($Reading, [string]$Own) {
    $starts = @{ 'Typed command' = 'Somebody typed or pasted this'; 'PowerShell history' = 'Somebody typed or pasted this'
                 'Running program' = 'This is running'; 'Shortcut' = 'A click on the shortcut starts this' }
    $used  = @{}
    $found = @(
        foreach ($entry in $Reading.Entries) {
            if ($Own -and $entry.Command -eq $Own) { continue }      # the daily check itself, letter by letter
            $start = if ($starts[[string]$entry.Kind]) { $starts[[string]$entry.Kind] } else { 'Windows starts this' }
            $steps = @(Get-Trail $entry.Command $Reading.Variables $start $entry.ScriptPath $entry.Script)
            $clues = @(Get-Clue $steps $entry)
            $level = Get-Level $clues $entry.Kind
            if ($level -eq 'Normal') { continue }
            foreach ($name in $steps.Names) { $used[$name] = $true }
            [pscustomobject]@{ Level = $level; Entry = $entry; Steps = $steps; Clues = $clues }
        }

        # Code in a variable that no command above asked for. Something else may be using it.
        $left = @($Reading.Variables | Where-Object { -not $used["$($_.Place)|$($_.Name)"] })
        $series = $left | Group-Object { $_.Name -replace '\d+$', '' } | Where-Object { $_.Count -ge 3 -and $_.Name -ne $_.Group[0].Name }
        $pieces = @(foreach ($group in $series) {
            $sorted = $group.Group | Sort-Object { [int64]($_.Name -replace '^.*?(\d{1,15})$', '$1') }
            [pscustomobject]@{ Place = $sorted[0].Place; Name = "$($sorted[0].Name) to $($sorted[-1].Name)"; Value = -join $sorted.Value }
        })
        foreach ($variable in $left + $pieces) {
            $steps = @(Get-Trail $variable.Value @() 'The variable holds this')
            $steps[0].Kind = 'variable'      # so that the report keeps it to itself if it is not code
            $steps[0].Code = Test-Code $variable.Value
            if (-not ($steps | Where-Object { $_.Code -or $_.Program -or $_.Locked })) { continue }
            $entry = New-Entry 'Variable' $variable.Place $variable.Name $variable.Value 'Nothing that I read asks for it'
            $clues = @(Get-Clue $steps $entry)
            $level = Get-Level $clues 'Variable'
            if ($level -ne 'Normal') { [pscustomobject]@{ Level = $level; Entry = $entry; Steps = $steps; Clues = $clues } }
        }
    )
    foreach ($level in 'Alarm', 'Look closer') { $found | Where-Object Level -eq $level }
}
