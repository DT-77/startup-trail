# Reads what starts with Windows, and the variables that Windows keeps. Everything is opened for reading only.

function New-Entry ([string]$Kind, [string]$Place, [string]$Name, [string]$Command, [string]$When) {
    [pscustomobject]@{ Kind = $Kind; Place = $Place; Name = $Name; Command = $Command; When = $When }
}

# All values of one registry key. A key that does not exist gives nothing. One that is closed to us goes on the Unread list.
function Read-Key ([string]$Hive, [string]$View, [string]$Path, $Unread) {
    $base = $key = $null
    try {
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($Hive, $View)
        $key  = $base.OpenSubKey($Path)
        if (-not $key) { return }
        foreach ($name in $key.GetValueNames()) {
            # Windows likes to fill in %names% while reading. Here the name itself is the clue, so it has to stay.
            $value = $key.GetValue($name, $null, 'DoNotExpandEnvironmentNames')
            if ($value -is [byte[]]) { $value = [Convert]::ToBase64String($value) }
            [pscustomobject]@{ Name = $(if ($name) { $name } else { '(Default)' }); Value = @($value) -join ' ' }
        }
    }
    catch { $Unread.Add("$Hive\$Path ($($_.Exception.GetBaseException().Message))") }
    finally { if ($key) { $key.Close() }; if ($base) { $base.Close() } }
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
function Read-Windows ([string]$TestKey) {
    $unread  = New-Object Collections.Generic.List[string]
    $entries = New-Object Collections.Generic.List[object]
    $version = 'Software\Microsoft\Windows\CurrentVersion'
    $machine = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment'

    # 1. The lists of programs that start at sign-in: for this person, for everybody, and for older 32-bit programs.
    $keys = foreach ($list in 'Run', 'RunOnce', 'Policies\Explorer\Run') {
        @{ Hive = 'CurrentUser'; View = 'Registry64'; Path = "$TestKey$version\$list"; Label = 'HKCU' }
        if (-not $TestKey) {
            @{ Hive = 'LocalMachine'; View = 'Registry64'; Path = "$version\$list"; Label = 'HKLM' }
            @{ Hive = 'LocalMachine'; View = 'Registry32'; Path = "$version\$list"; Label = 'HKLM (32-bit)' }
        }
    }
    foreach ($key in $keys) {
        foreach ($value in Read-Key $key.Hive $key.View $key.Path $unread) {
            $entries.Add((New-Entry 'Startup entry' "$($key.Label)\$($key.Path)" $value.Name $value.Value 'At sign-in'))
        }
    }

    # 2. The variables. One name is special: Windows runs whatever is in UserInitMprLogonScript at sign-in.
    $variables = @(
        foreach ($value in Read-Key 'CurrentUser' 'Registry64' "${TestKey}Environment" $unread) {
            [pscustomobject]@{ Place = "HKCU\${TestKey}Environment"; Name = $value.Name; Value = $value.Value }
        }
        if (-not $TestKey) {
            foreach ($value in Read-Key 'LocalMachine' 'Registry64' $machine $unread) {
                [pscustomobject]@{ Place = "HKLM\$machine"; Name = $value.Name; Value = $value.Value }
            }
        }
    )
    foreach ($variable in $variables | Where-Object Name -eq 'UserInitMprLogonScript') {
        $entries.Add((New-Entry 'Logon script' $variable.Place $variable.Name $variable.Value 'At sign-in'))
    }
    $variables = @($variables | Where-Object Name -ne 'UserInitMprLogonScript')

    $otherTasks = 0
    if (-not $TestKey) {
        # 3. The program that shows the desktop, and the one that runs right before it.
        $winlogon = 'Software\Microsoft\Windows NT\CurrentVersion\Winlogon'
        foreach ($hive in @{ Hive = 'CurrentUser'; Label = 'HKCU' }, @{ Hive = 'LocalMachine'; Label = 'HKLM' }) {
            foreach ($value in Read-Key $hive.Hive 'Registry64' $winlogon $unread | Where-Object Name -in 'Shell', 'Userinit') {
                $entries.Add((New-Entry 'Sign-in setting' "$($hive.Label)\$winlogon" $value.Name $value.Value 'At sign-in'))
            }
        }

        # 4. The two startup folders. A shortcut is only read, not opened.
        $shell = New-Object -ComObject WScript.Shell
        foreach ($folder in [Environment]::GetFolderPath('Startup'), [Environment]::GetFolderPath('CommonStartup')) {
            if (-not $folder -or -not (Test-Path -LiteralPath $folder)) { continue }
            try {
                foreach ($file in Get-ChildItem -LiteralPath $folder -File -Force -ErrorAction Stop | Where-Object Name -ne 'desktop.ini') {
                    $command = $file.FullName
                    if ($file.Extension -eq '.lnk') {
                        $link = $shell.CreateShortcut($file.FullName)
                        $command = "$($link.TargetPath) $($link.Arguments)".Trim()
                    }
                    $entries.Add((New-Entry 'Startup folder' $folder $file.Name $command 'At sign-in'))
                }
            }
            catch { $unread.Add("$folder ($($_.Exception.Message))") }
        }

        # 5. Scheduled tasks. Some start a part of Windows and have no command, so those are only counted.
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
    }

    $me = New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
    [pscustomobject]@{
        Time       = Get-Date
        Admin      = $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        Entries    = $entries.ToArray()
        Variables  = $variables
        OtherTasks = $otherTasks
        Unread     = $unread.ToArray()
    }
}
