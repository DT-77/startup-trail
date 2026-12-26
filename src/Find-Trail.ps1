# Follows a command to the code behind it, and judges what it finds.

# A strong clue is something that normal programs rarely do. A weak clue is common, and only counts together with others.
$ClueList = @(
    @{ Id = 'variable';  Strong = $true;  Says = 'The code is kept in a variable, where nobody looks.' }
    @{ Id = 'scrambled'; Strong = $true;  Says = 'The code is scrambled, so that nobody can read it.' }
    @{ Id = 'program';   Strong = $true;  Says = 'A whole program is hidden in the text.' }
    @{ Id = 'registry';  Strong = $true;  Says = 'It takes its code out of the registry instead of a file.'
        Pattern = '\b(get-itemproperty(value)?|gp|gpv|regread)\b.{0,40}\bhk(cu|lm|ey_)|registry::hk' }
    @{ Id = 'runs-text'; Strong = $true;  Says = 'It treats text as a program and runs it.'
        Pattern = '(?<![\w\\/.-])iex(?![\w\\/.])|invoke-expression|scriptblock\]?::create|invokescript|\|\s*(powershell|pwsh|cmd)(\.exe)?\b|rundll32.{0,20}javascript:|mshta.{0,20}(java|vb)script:|regsvr32.{0,80}scrobj|\$(env:comspec|pshome|shellid)\s*\[|(?m)\b(cmd|powershell|pwsh)(\.exe)?["'']?\s.{0,60}[-/][ck][a-z]*\s+["'']?(%[^%\\\s]+%|!\w+!)["'']?\s*$' }
    @{ Id = 'download';  Strong = $true;  Says = 'It downloads something.'
        Pattern = 'download(string|file|data)|net\.webclient|invoke-(webrequest|restmethod)|(?<![\w\\/.-])(iwr|irm)(?![\w\\/.])|start-bitstransfer|net\.http|bitsadmin.{0,40}/transfer|certutil.{0,40}urlcache|\b(curl|wget)(\.exe)?\s|mshta(\.exe)?["'']?\s+["'']?https?:' }
    @{ Id = 'memory';    Strong = $true;  Says = 'It puts code straight into memory, without a file.'
        Pattern = 'virtualalloc|writeprocessmemory|createremotethread|createthread|queueuserapc|ntmapviewofsection|assembly\]?::load\b' }
    @{ Id = 'tool';      Strong = $false; Says = 'It starts a tool that runs scripts.'
        Pattern = '\b(powershell|pwsh|mshta|wscript|cscript)(\.exe)?["'']?(\s|$)|\bcmd(\.exe)?["'']?\s+/[ck]' }
    @{ Id = 'window';    Strong = $false; Says = 'It hides its window.'
        Pattern = '\s[-/]w[a-z]*\s+["'']?(h[a-z]*|1)\b|conhost(\.exe)?["'']?\s.{0,20}--headless' }
    @{ Id = 'policy';    Strong = $false; Says = 'It skips the Windows setting that stops unknown scripts.'
        Pattern = '\s[-/]e(p|x[a-z]*)\s+["'']?(bypass|unrestricted)' }
)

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

# The whole way from a command to its code. Each step is a text, and says how we got there.
function Get-Trail ([string]$Text, $Variables, [string]$Start) {
    $steps = New-Object Collections.Generic.List[object]
    $seen  = @{ $Text = $true }
    $hints = $Text
    $steps.Add([pscustomobject]@{ Kind = 'start'; How = $Start; Text = $Text; Code = $true; Program = $false; Locked = $false; Names = @() })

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
            $steps.Add([pscustomobject]@{ Kind = $new.Kind; How = $new.How; Text = $new.Text; Code = (Test-Code $new.Text); Program = [bool]$new.Program; Locked = $false; Names = $new.Names })
        }
    }
    $steps.ToArray()
}

# Which clues are on this trail. Text that is not code is left out, so that a web address in a setting does not count.
function Get-Clue ($Steps, [switch]$StartsInVariable) {
    $code = (@($Steps | Where-Object Code | ForEach-Object { Get-PlainForm $_.Text }) -join "`n")
    $inside = {
        param($step)     # a variable counts when it holds code, or when something that came out of it does
        $step.Code -or $step.Program -or $step.Locked
    }
    $layers  = @($Steps | Where-Object { $_.Kind -eq 'layer' -and ($_.Code -or $_.Program) })
    $locked  = @($Steps | Where-Object Locked)
    $holders = @($Steps | Where-Object { $_.Kind -eq 'variable' -and ((& $inside $_) -or $layers) })

    foreach ($clue in $ClueList) {
        $there = switch ($clue.Id) {
            'variable'  { $StartsInVariable -or $holders.Count -gt 0 }
            'scrambled' { $layers.Count -gt 0 -or $locked.Count -gt 0 }
            'program'   { @($Steps | Where-Object Program).Count -gt 0 }
            default     { Test-Pattern $code $clue.Pattern }
        }
        if ($there) { [pscustomobject]$clue }
    }
}

# Two strong clues are an alarm. One strong clue, or two weak ones, are worth a look.
function Get-Level ($Clues) {
    $strong = @($Clues | Where-Object Strong).Count
    $weak   = @($Clues | Where-Object { -not $_.Strong }).Count
    if ($strong -ge 2) { 'Alarm' } elseif ($strong -eq 1 -or $weak -ge 2) { 'Look closer' } else { 'Normal' }
}

# Judges everything that was read. Gives back only what is worth a person's time.
function Find-Trouble ($Reading) {
    $used  = @{}
    $found = @(
        foreach ($entry in $Reading.Entries) {
            $steps = @(Get-Trail $entry.Command $Reading.Variables 'Windows starts this')
            $clues = @(Get-Clue $steps)
            $level = Get-Level $clues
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
            $clues = @(Get-Clue $steps -StartsInVariable)
            $entry = New-Entry 'Variable' $variable.Place $variable.Name $variable.Value 'Nothing that I read asks for it'
            [pscustomobject]@{ Level = Get-Level $clues; Entry = $entry; Steps = $steps; Clues = $clues }
        }
    )
    foreach ($level in 'Alarm', 'Look closer') { $found | Where-Object Level -eq $level }
}
