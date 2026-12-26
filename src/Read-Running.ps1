# Reads what is going on right now: running programs, typed commands, protection, and old software. For reading only.

# The programs that run now, and whether they talk to the internet. This checker and the window it runs in are left out.
function Read-Running ($Unread) {
    try { $all = @(Get-CimInstance Win32_Process -ErrorAction Stop) } catch { $Unread.Add("Running programs ($($_.Exception.Message))"); return }
    $private = '^(127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|0\.|::|fe80|f[cd])'
    $online  = @{}
    try { foreach ($line in Get-NetTCPConnection -State Established -ErrorAction Stop) { if ($line.RemoteAddress -notmatch $private) { $online[[int]$line.OwningProcess] = $true } } }
    catch { $Unread.Add("Connections ($($_.Exception.Message))") }

    $parent = @{}; foreach ($item in $all) { $parent[[int]$item.ProcessId] = [int]$item.ParentProcessId }
    $mine = @{}; $id = $PID
    while ($id -and -not $mine[$id]) { $mine[$id] = $true; $id = $parent[$id] }

    $seen = @{}
    foreach ($item in $all | Where-Object { $_.ExecutablePath -and -not $mine[[int]$_.ProcessId] }) {
        $isOnline = [bool]$online[[int]$item.ProcessId]
        $key = "$($item.CommandLine)|$isOnline"
        if ($seen[$key]) { continue }      # a browser runs the same program many times
        $seen[$key] = $true
        New-Entry 'Running program' 'Right now' "$($item.Name) (number $($item.ProcessId))" $(if ($item.CommandLine) { $item.CommandLine } else { "`"$($item.ExecutablePath)`"" }) 'Running now' @{ Path = $item.ExecutablePath; Online = $isOnline }
    }
}

# What somebody typed or pasted. Fake "I am not a robot" pages get people to paste malware here themselves (ClickFix, FileFix).
function Read-Typed {
    $explorer = 'Software\Microsoft\Windows\CurrentVersion\Explorer'
    $none = New-Object Collections.Generic.List[string]
    foreach ($value in Read-Key 'CurrentUser' 'Registry64' "$explorer\RunMRU" $none | Where-Object Name -ne 'MRUList') {
        New-Entry 'Typed command' "HKCU\$explorer\RunMRU" "Windows key + R, entry $($value.Name)" ($value.Value -replace '\\1$', '') 'Typed or pasted by somebody'
    }
    foreach ($value in Read-Key 'CurrentUser' 'Registry64' "$explorer\TypedPaths" $none) {
        New-Entry 'Typed command' "HKCU\$explorer\TypedPaths" "Address bar of Explorer, $($value.Name)" $value.Value 'Typed or pasted by somebody'
    }
    $history = "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
    if (Test-Path -LiteralPath $history) {
        $number = 0
        foreach ($line in [IO.File]::ReadAllLines($history)) {
            $number++
            if ($line.Length -gt 15 -and (Test-Code $line)) { New-Entry 'PowerShell history' $history "Line $number" $line 'Typed or pasted by somebody' }
        }
    }
}

# Is anything between the keyboard and Windows, is the protection on, and was a log emptied?
function Read-Protection ($Unread) {
    $class = 'SYSTEM\CurrentControlSet\Control\Class\{4d36e96b-e325-11ce-bfc1-08002be10318}'
    foreach ($value in Read-Key 'LocalMachine' 'Registry64' $class $Unread | Where-Object Name -in 'UpperFilters', 'LowerFilters') {
        foreach ($name in $value.Value -split '\s+' | Where-Object { $_ -and $_ -ne 'kbdclass' }) {
            $image = (Read-Key 'LocalMachine' 'Registry64' "SYSTEM\CurrentControlSet\Services\$name" $Unread | Where-Object Name -eq 'ImagePath').Value
            $file  = if ($image) { $image -replace '^\\SystemRoot', $env:windir -replace '^\\\?\?\\', '' -replace '^system32', "$env:windir\system32" } else { "$env:windir\system32\drivers\$name.sys" }
            $signed = Get-Signed $file
            New-Entry 'Keyboard driver' "HKLM\$class" $name $file 'Each time you press a key' @{ Path = $file; Signed = $signed; Facts = @(if ($signed -ne 'yes') { 'keyboard' }) }
        }
    }

    try {
        $other = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop | Where-Object displayName -notmatch 'Defender').Count
        if (-not $other -and -not (Get-MpComputerStatus -ErrorAction Stop).RealTimeProtectionEnabled) {
            New-Entry 'Protection' 'Windows Security' 'Real-time protection' '' 'Now' @{ Facts = @('off'); Detail = 'Windows Defender does not check files right now, and no other antivirus is installed.' }
        }
        $settings = Get-MpPreference -ErrorAction Stop
        foreach ($path in @($settings.ExclusionPath) + @($settings.ExclusionProcess) + @($settings.ExclusionExtension | Where-Object { $_ } | ForEach-Object { "*.$($_.TrimStart('.'))" })) {
            if (-not $path) { continue }
            if ($path -like 'N/A:*') { $Unread.Add('The list of places that Windows Defender skips (only an administrator can see it)'); break }
            New-Entry 'Protection' 'Windows Security' "Skips $path" '' 'Always' @{ Facts = @('exclusion'); Detail = "Windows Defender does not look at $path. Did you set that yourself?" }
        }
    }
    catch { Write-Verbose "Defender did not answer: $($_.Exception.Message)" }      # Windows Server and other antivirus programs

    foreach ($log in @{ Name = 'System'; Id = 104 }, @{ Name = 'Security'; Id = 1102 }) {
        try {
            foreach ($event in Get-WinEvent -FilterHashtable @{ LogName = $log.Name; ProviderName = 'Microsoft-Windows-Eventlog'; Id = $log.Id; StartTime = (Get-Date).AddDays(-30) } -MaxEvents 5 -ErrorAction Stop) {
                New-Entry 'Log' 'Event Viewer' "Emptied on $($event.TimeCreated.ToString('d MMMM, HH:mm', [cultureinfo]::InvariantCulture))" '' 'Once' @{ Facts = @('log-cleared'); Detail = ($event.Message -split "`n")[0] }
            }
        }
        catch { if ($_.FullyQualifiedErrorId -notmatch 'NoMatchingEvents') { $Unread.Add("The $($log.Name) log ($($_.Exception.Message))") } }
    }

    $hosts = "$env:windir\System32\drivers\etc\hosts"
    if (Test-Path -LiteralPath $hosts) {
        foreach ($line in [IO.File]::ReadAllLines($hosts) | Where-Object { $_ -match '^\s*[\d:]' -and (($_ -replace '#.*', '') -match $Rules.securitySites) }) {
            New-Entry 'Protection' $hosts 'Changed address' '' 'Always' @{ Facts = @('hosts'); Detail = $line.Trim() }
        }
    }
}

# Old software with a hole that malware uses. This says nothing about malware on the PC, only about an open door.
function Read-WeakSpot {
    $none = New-Object Collections.Generic.List[string]
    $uninstall = 'Software\Microsoft\Windows\CurrentVersion\Uninstall'
    foreach ($place in @('LocalMachine', 'Registry64'), @('LocalMachine', 'Registry32'), @('CurrentUser', 'Registry64')) {
        foreach ($id in Read-SubKeyName $place[0] $place[1] $uninstall) {
            $facts = @{}; foreach ($value in Read-Key $place[0] $place[1] "$uninstall\$id" $none | Where-Object Name -in 'DisplayName', 'DisplayVersion') { $facts[$value.Name] = $value.Value }
            foreach ($spot in $WeakSpots.windows) {
                if ($facts.DisplayName -match $spot.name -and (Test-Older $facts.DisplayVersion $spot.below)) {
                    [pscustomobject]@{ Name = "$($spot.product) $($facts.DisplayVersion)"; Text = "$($spot.says) Update to $($spot.below) or later."; Cve = $spot.cve; Exploited = $spot.exploited }
                }
            }
        }
    }
    $last = Get-HotFix -ErrorAction SilentlyContinue | Where-Object InstalledOn | Sort-Object InstalledOn -Descending | Select-Object -First 1
    if ($last -and $last.InstalledOn -lt (Get-Date).AddDays(-$WeakSpots.oldAfterDays)) {
        [pscustomobject]@{ Name = 'Windows'; Text = "The last update is from $($last.InstalledOn.ToString('d MMMM yyyy', [cultureinfo]::InvariantCulture)). Microsoft closes holes every month."; Cve = ''; Exploited = $false }
    }
}

function Test-Older ([string]$Version, [string]$Than) {
    $numbers = [regex]::Match($Version, '\d+(\.\d+){1,3}').Value
    $numbers -and [version]$numbers -lt [version]$Than
}

# --- Files ---------------------------------------------------------------------------------------------------------

# Only an administrator can write to the Windows and Program Files folders, apart from a few folders in Windows.
function Test-Open ([string]$Path) {
    if ($Path -match $Rules.folders.windows) { return $true }
    -not ($Path -match '^[a-z]:\\(windows|program files|program files \(x86\))\\' -or $Path -match '^[a-z]:\\programdata\\microsoft\\windows defender\\')
}

function Get-Signed ([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return '' }
    switch ((Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction SilentlyContinue).Status) {
        'Valid'        { 'yes' }
        'NotSigned'    { 'no' }
        'HashMismatch' { 'broken' }
        default        { 'no' }
    }
}

# The program file that a command starts. For rundll32 and regsvr32 it is the file that they load.
function Get-CommandFile ([string]$Command) {
    $text = [Environment]::ExpandEnvironmentVariables($Command).Trim()
    if ($text -match '\b(rundll32|regsvr32)(\.exe)?["'']?\s' -and $text -match '["'']?([a-z]:\\[^"'',*?<>|]+?\.\w{2,4})["'']?\s*(,|\s|$)' -and $Matches[1] -notmatch '(rundll32|regsvr32)\.exe$') { return $Matches[1] }
    if ($text -match '^"([^"]+)"') { $file = $Matches[1] }
    elseif ($text -match '^(.+?\.(exe|com|scr|pif|bat|cmd|vbs|vbe|js|jse|wsf|hta|ps1|msi|dll|cpl))(\s|,|$)') { $file = $Matches[1] }
    else { $file = ($text -split '\s')[0] }
    if ($file -match '^([a-z]:\\|\\\\)' -and $file -notmatch '[<>|?*]') { $file } else { '' }
}

# Adds what the disk can tell: who signed the file, which words are in it, and the script that a command opens.
$FileMemory = @{}
function Add-FileFact ($Entry) {
    if (-not $Entry.Path -and $Entry.Command) { $Entry.Path = Get-CommandFile $Entry.Command }
    if ($Entry.Path -and -not $Entry.Signed -and (Test-Open $Entry.Path)) {
        if (-not $FileMemory.ContainsKey($Entry.Path)) {
            $signed = Get-Signed $Entry.Path
            $FileMemory[$Entry.Path] = @{ Signed = $signed; Facts = @(if ($signed -in 'no', 'broken') { Find-FileWord $Entry.Path }) }
        }
        $Entry.Signed = $FileMemory[$Entry.Path].Signed
        $Entry.Facts  = @($Entry.Facts) + $FileMemory[$Entry.Path].Facts
    }
    if ($Entry.ScriptPath -or $Entry.Kind -in 'Typed command', 'PowerShell history', 'Protection', 'Log') { return }
    $text = [Environment]::ExpandEnvironmentVariables($Entry.Command)
    if ($text -match '["'']?([a-z]:\\[^"''*?<>|]+?\.(ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|py|pyw|ahk))\b(?!\\)') {
        $file = $Matches[1]      # the next line would write over it
        if (-not (Test-Open $file)) { return }
        $Entry.ScriptPath = $file
        try { if ((Get-Item -LiteralPath $file -Force -ErrorAction Stop).Length -lt 1MB) { $Entry.Script = [IO.File]::ReadAllText($file) } }
        catch { Write-Verbose 'The script is gone, or it is closed to us.' }
    }
}

# Looks for telling words inside a program that nobody signed. Each group needs at least one of its words.
function Find-FileWord ([string]$Path) {
    try {
        if ((Get-Item -LiteralPath $Path -Force).Length -gt 40MB) { return }
        $text = [Text.Encoding]::GetEncoding(28591).GetString([IO.File]::ReadAllBytes($Path)).Replace("`0", '')
    }
    catch { return }
    foreach ($clue in $Rules.fileWords.PSObject.Properties) {
        $missing = @($clue.Value | Where-Object { -not ($_ | Where-Object { $text.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 } | Select-Object -First 1) })
        if (-not $missing) { $clue.Name }
    }
}
