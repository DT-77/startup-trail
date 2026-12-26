# Reads what starts with Windows, and the variables that Windows keeps. Everything is opened for reading only.

# One thing to judge. More holds what else is known about it, such as its file or a clue that the reader itself saw.
function New-Entry ([string]$Kind, [string]$Place, [string]$Name, [string]$Command, [string]$When, [hashtable]$More = @{}) {
    $entry = [ordered]@{
        Kind = $Kind; Place = $Place; Name = $Name; Command = $Command; When = $When
        Path = ''; Signed = ''; Online = $false; ScriptPath = ''; Script = ''; Facts = @(); Detail = ''
    }
    foreach ($key in $More.Keys) { $entry[$key] = $More[$key] }
    [pscustomobject]$entry
}

function Open-Key ([string]$Hive, [string]$View, [string]$Path) {
    [Microsoft.Win32.RegistryKey]::OpenBaseKey($Hive, $View).OpenSubKey($Path)      # without a second word, this opens for reading only
}

# All values of one registry key. A key that does not exist gives nothing. One that is closed to us goes on the Unread list.
function Read-Key ([string]$Hive, [string]$View, [string]$Path, $Unread) {
    $key = $null
    try {
        $key = Open-Key $Hive $View $Path
        if (-not $key) { return }
        foreach ($name in $key.GetValueNames()) {
            # Windows likes to fill in %names% while reading. Here the name itself is the clue, so it has to stay.
            $value = $key.GetValue($name, $null, 'DoNotExpandEnvironmentNames')
            if ($value -is [byte[]]) { $value = [Convert]::ToBase64String($value) }
            [pscustomobject]@{ Name = $(if ($name) { $name } else { '(Default)' }); Value = @($value) -join ' ' }
        }
    }
    catch { $Unread.Add("$Hive\$Path ($($_.Exception.GetBaseException().Message))") }
    finally { if ($key) { $key.Close() } }
}

function Read-SubKeyName ([string]$Hive, [string]$View, [string]$Path) {
    try { $key = Open-Key $Hive $View $Path; if ($key) { $key.GetSubKeyNames(); $key.Close() } } catch { Write-Verbose "$Path is closed" }
}

# Says in words when a scheduled task runs.
function Get-TaskTime ($Task) {
    if ($Task.State -eq 'Disabled') { return 'Turned off' }
    $words = foreach ($trigger in $Task.Triggers) {
        switch -Regex ($trigger.CimClass.CimClassName) {
            'Logon'             { 'At sign-in'; break }
            'Boot'              { 'When the PC starts'; break }
            'Time|Daily|Weekly' { 'On a schedule'; break }
            default             { 'When something happens' }
        }
    }
    if ($words) { ($words | Select-Object -Unique) -join ', ' } else { 'Only when something asks for it' }
}

# TestKey is for the tests. It reads a copy of the same keys under HKCU, where Windows starts nothing.
function Read-Startup ($Unread, [string]$TestKey) {
    $version = 'Software\Microsoft\Windows\CurrentVersion'
    foreach ($list in 'Run', 'RunOnce', 'RunOnceEx', 'Policies\Explorer\Run') {
        $keys = @(@{ Hive = 'CurrentUser'; View = 'Registry64'; Path = "$TestKey$version\$list"; Label = 'HKCU' })
        if (-not $TestKey) {
            $keys += @{ Hive = 'LocalMachine'; View = 'Registry64'; Path = "$version\$list"; Label = 'HKLM' }
            $keys += @{ Hive = 'LocalMachine'; View = 'Registry32'; Path = "$version\$list"; Label = 'HKLM (32-bit)' }
        }
        foreach ($key in $keys) {
            foreach ($value in Read-Key $key.Hive $key.View $key.Path $Unread) {
                New-Entry 'Startup entry' "$($key.Label)\$($key.Path)" $value.Name $value.Value 'At sign-in'
            }
        }
    }
    # One name among the variables is special: Windows runs whatever is in UserInitMprLogonScript at sign-in.
    foreach ($value in Read-Key 'CurrentUser' 'Registry64' "${TestKey}Environment" $Unread | Where-Object Name -eq 'UserInitMprLogonScript') {
        New-Entry 'Logon script' "HKCU\${TestKey}Environment" $value.Name $value.Value 'At sign-in'
    }
}

function Read-Variable ($Unread, [string]$TestKey) {
    $places = @(, @('CurrentUser', "${TestKey}Environment", 'HKCU'))
    if (-not $TestKey) { $places += , @('LocalMachine', 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment', 'HKLM') }
    foreach ($place in $places) {
        foreach ($value in Read-Key $place[0] 'Registry64' $place[1] $Unread | Where-Object Name -ne 'UserInitMprLogonScript') {
            [pscustomobject]@{ Place = "$($place[2])\$($place[1])"; Name = $value.Name; Value = $value.Value }
        }
    }
}

# The quieter ways to start with Windows. Malware uses them because few people know them.
function Read-QuietStart ($Unread) {
    $nt = 'Software\Microsoft\Windows NT\CurrentVersion'
    foreach ($hive in @{ Hive = 'CurrentUser'; Label = 'HKCU' }, @{ Hive = 'LocalMachine'; Label = 'HKLM' }) {
        foreach ($value in Read-Key $hive.Hive 'Registry64' "$nt\Winlogon" $Unread | Where-Object Name -in 'Shell', 'Userinit', 'Taskman') {
            New-Entry 'Sign-in setting' "$($hive.Label)\$nt\Winlogon" $value.Name $value.Value 'At sign-in'
        }
        foreach ($value in Read-Key $hive.Hive 'Registry64' "$nt\Windows" $Unread | Where-Object { $_.Name -in 'Load', 'Run', 'AppInit_DLLs' -and $_.Value.Trim() }) {
            New-Entry 'Sign-in setting' "$($hive.Label)\$nt\Windows" $value.Name $value.Value 'At sign-in' @{ Facts = @(if ($value.Name -eq 'AppInit_DLLs') { 'appinit' }) }
        }
        foreach ($value in Read-Key $hive.Hive 'Registry64' 'Software\Microsoft\Command Processor' $Unread | Where-Object Name -eq 'AutoRun') {
            New-Entry 'Command window setting' "$($hive.Label)\Software\Microsoft\Command Processor" $value.Name $value.Value 'Each time a command window opens'
        }
        # Parts that programs load by a number. If one is listed for this person, it wins from the real one.
        if ($hive.Hive -eq 'CurrentUser') {
            foreach ($id in Read-SubKeyName 'CurrentUser' 'Registry64' 'Software\Classes\CLSID') {
                foreach ($kind in 'InprocServer32', 'LocalServer32') {
                    foreach ($value in Read-Key 'CurrentUser' 'Registry64' "Software\Classes\CLSID\$id\$kind" $Unread | Where-Object Name -eq '(Default)') {
                        New-Entry 'Program part' "HKCU\Software\Classes\CLSID\$id" $id $value.Value 'When a program asks for it'
                    }
                }
            }
        }
    }
    foreach ($id in Read-SubKeyName 'LocalMachine' 'Registry64' 'Software\Microsoft\Active Setup\Installed Components') {
        foreach ($value in Read-Key 'LocalMachine' 'Registry64' "Software\Microsoft\Active Setup\Installed Components\$id" $Unread | Where-Object Name -eq 'StubPath') {
            New-Entry 'First sign-in' 'HKLM\Software\Microsoft\Active Setup' $id $value.Value 'At the first sign-in of each person'
        }
    }
    foreach ($list in @{ Key = "$nt\Image File Execution Options"; Name = 'Debugger' }, @{ Key = "$nt\SilentProcessExit"; Name = 'MonitorProcess' }) {
        foreach ($program in Read-SubKeyName 'LocalMachine' 'Registry64' $list.Key) {
            foreach ($value in Read-Key 'LocalMachine' 'Registry64' "$($list.Key)\$program" $Unread | Where-Object Name -eq $list.Name) {
                New-Entry 'Stand-in' "HKLM\$($list.Key)" $program $value.Value "When $program starts or ends" @{ Facts = @('ifeo') }
            }
        }
    }
    $normal = '', '""', 'msv1_0', 'kerberos', 'schannel', 'wdigest', 'tspkg', 'pku2u', 'cloudap', 'negoexts', 'livessp', 'scecli', 'rassfm'
    foreach ($value in Read-Key 'LocalMachine' 'Registry64' 'SYSTEM\CurrentControlSet\Control\Lsa' $Unread | Where-Object Name -in 'Security Packages', 'Authentication Packages', 'Notification Packages') {
        foreach ($part in $value.Value -split '\s+' | Where-Object { $_ -notin $normal }) {
            New-Entry 'Sign-in part' 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa' $value.Name $part 'When the PC starts' @{ Facts = @('lsa') }
        }
    }

    try {
        foreach ($service in Get-CimInstance Win32_Service -ErrorAction Stop | Where-Object { $_.PathName -and $_.StartMode -ne 'Disabled' }) {
            $command = $service.PathName
            if ($command -match '\\svchost\.exe') {     # a host for many services: the real file is one key further
                $dll = Read-Key 'LocalMachine' 'Registry64' "SYSTEM\CurrentControlSet\Services\$($service.Name)\Parameters" $Unread | Where-Object Name -eq 'ServiceDll'
                if ($dll) { $command = $dll.Value }
            }
            # Some services get a new number behind their name at each start, such as cbdhsvc_5a3f2. Without this they would always be new.
            New-Entry 'Service' 'Services' ($service.Name -replace '_[0-9a-f]{4,8}$', '') $command $(if ($service.StartMode -eq 'Auto') { 'When the PC starts' } else { 'When something asks for it' })
        }
    }
    catch { $Unread.Add("Services ($($_.Exception.Message))") }

    try {
        foreach ($kind in 'CommandLineEventConsumer', 'ActiveScriptEventConsumer') {
            foreach ($item in Get-CimInstance -Namespace root/subscription -ClassName $kind -ErrorAction Stop) {
                New-Entry 'WMI' 'root\subscription' $item.Name "$($item.ExecutablePath) $($item.CommandLineTemplate) $($item.ScriptText)".Trim() 'When something happens' @{ Facts = @('wmi') }
            }
        }
    }
    catch { $Unread.Add("WMI ($($_.Exception.Message))") }

    $documents = [Environment]::GetFolderPath('MyDocuments')
    foreach ($folder in "$documents\WindowsPowerShell", "$documents\PowerShell", "$env:windir\System32\WindowsPowerShell\v1.0", "$env:ProgramFiles\PowerShell\7") {
        foreach ($name in 'profile.ps1', 'Microsoft.PowerShell_profile.ps1') {
            if (Test-Path -LiteralPath "$folder\$name") {
                New-Entry 'PowerShell profile' $folder $name "$folder\$name" 'Each time PowerShell opens' @{ ScriptPath = "$folder\$name"; Script = [IO.File]::ReadAllText("$folder\$name") }
            }
        }
    }
}

# A shortcut is only read, not opened. Windows shows about 260 letters of its command, so malware hides the rest behind blanks.
function Read-Shortcut ([string]$File, $Shell) {
    $link = $Shell.CreateShortcut($File)
    ConvertFrom-Shortcut $link.TargetPath $link.Arguments
}

function ConvertFrom-Shortcut ([string]$Target, [string]$Words) {
    [pscustomobject]@{
        Command = "$Target $($Words -replace '\s{20,}', ' ')".Trim()
        Facts   = @(if ($Words -match '\s{50,}\S') { 'padding' })
    }
}

function Read-Folder ($Unread) {
    $shell = New-Object -ComObject WScript.Shell
    $start = [Environment]::GetFolderPath('Startup'), [Environment]::GetFolderPath('CommonStartup')
    $other = [Environment]::GetFolderPath('Desktop'), [Environment]::GetFolderPath('CommonDesktopDirectory'), [Environment]::GetFolderPath('Programs'),
             "$env:APPDATA\Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar", "$env:USERPROFILE\Downloads"
    foreach ($folder in $start + $other) {
        if (-not $folder -or -not (Test-Path -LiteralPath $folder)) { continue }
        $starts = $folder -in $start
        try {
            foreach ($file in Get-ChildItem -LiteralPath $folder -File -Force -ErrorAction Stop | Where-Object { $_.Name -ne 'desktop.ini' -and ($starts -or $_.Extension -eq '.lnk') }) {
                $read = if ($file.Extension -eq '.lnk') { Read-Shortcut $file.FullName $shell } else { [pscustomobject]@{ Command = "`"$($file.FullName)`""; Facts = @() } }
                New-Entry $(if ($starts) { 'Startup folder' } else { 'Shortcut' }) $folder $file.Name $read.Command $(if ($starts) { 'At sign-in' } else { 'When somebody clicks on it' }) @{ Facts = $read.Facts }
            }
        }
        catch { $Unread.Add("$folder ($($_.Exception.Message))") }
    }
}

# TestKey is for the tests, and Quick leaves out everything but the startup places.
function Read-Windows ([string]$TestKey) {
    $unread  = New-Object Collections.Generic.List[string]
    $entries = New-Object Collections.Generic.List[object]
    $otherTasks = 0
    foreach ($entry in Read-Startup $unread $TestKey) { $entries.Add($entry) }

    if (-not $TestKey) {
        foreach ($entry in Read-QuietStart $unread) { $entries.Add($entry) }
        foreach ($entry in Read-Folder $unread)     { $entries.Add($entry) }

        # Some scheduled tasks start a part of Windows and have no command, so those are only counted.
        try {
            foreach ($task in Get-ScheduledTask -ErrorAction Stop) {
                $number = 0
                foreach ($action in $task.Actions) {
                    if ($action.CimClass.CimClassName -ne 'MSFT_TaskExecAction') { $otherTasks++; continue }
                    $number++
                    $name = "$($task.TaskPath)$($task.TaskName)$(if ($number -gt 1) { " (command $number)" })"
                    $entries.Add((New-Entry 'Scheduled task' 'Task Scheduler' $name "$($action.Execute) $($action.Arguments)".Trim() (Get-TaskTime $task)))
                }
            }
        }
        catch { $unread.Add("Scheduled tasks ($($_.Exception.Message))") }

        foreach ($entry in Read-Running $unread)    { $entries.Add($entry) }
        foreach ($entry in Read-Typed)              { $entries.Add($entry) }
        foreach ($entry in Read-Protection $unread) { $entries.Add($entry) }
        foreach ($entry in $entries) { Add-FileFact $entry }
    }

    $me = New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
    [pscustomobject]@{
        Time       = Get-Date
        System     = 'Windows'
        Admin      = $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        Entries    = $entries.ToArray()
        Variables  = @(Read-Variable $unread $TestKey)
        OtherTasks = $otherTasks
        WeakSpots  = @(if (-not $TestKey) { Read-WeakSpot })
        Unread     = $unread.ToArray()
    }
}
