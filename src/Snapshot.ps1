# Remembers what a clean day looks like, and says what is different later.
# Commands and variables can hold passwords. So the file keeps a fingerprint of each one, and never the text itself.

function Get-Fingerprint ([string]$Text) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { -join ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text)) | ForEach-Object { $_.ToString('x2') }) }
    finally { $sha.Dispose() }
}

# Programs that run now and typed commands change all the time, so they are left out.
$NotKept = 'Running program', 'Typed command', 'PowerShell history', 'Log'

# Everything that starts with the PC, as "where it is" and "what it looks like".
function Get-Print ($Reading) {
    $prints = [ordered]@{}
    foreach ($entry in $Reading.Entries | Where-Object Kind -notin $NotKept) { $prints["$($entry.Kind) | $($entry.Place) | $($entry.Name)"] = Get-Fingerprint "$($entry.Command)$($entry.Script)$($entry.Detail)" }
    foreach ($variable in $Reading.Variables) { $prints["Variable | $($variable.Place) | $($variable.Name)"] = Get-Fingerprint $variable.Value }
    $prints
}

function Save-Snapshot ($Reading, [string]$Path) {
    $prints = Get-Print $Reading
    $items  = @(foreach ($key in $prints.Keys) { [ordered]@{ Item = $key; Print = $prints[$key] } })
    $json   = [ordered]@{ Made = $Reading.Time.ToString('s'); Admin = $Reading.Admin; Items = $items } | ConvertTo-Json -Depth 4
    [IO.File]::WriteAllText($Path, $json)
}

# Gives nothing if there is no snapshot yet. A damaged one is an error, because "nothing new" would be a lie.
function Compare-Snapshot ($Reading, [string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return }
    try {
        $old = [IO.File]::ReadAllText($Path) | ConvertFrom-Json
        $made = [datetime]$old.Made
        if (-not $old.Items) { throw 'it is empty' }
    }
    catch { throw "The snapshot can't be read ($($_.Exception.Message)). Delete $Path and make a new one." }

    $was = @{}
    foreach ($item in $old.Items) { $was[$item.Item] = $item.Print }
    $now = Get-Print $Reading
    [pscustomobject]@{
        Made      = $made
        SameRight = [bool]$old.Admin -eq $Reading.Admin      # with admin rights Windows shows more, so more looks new
        New       = @($now.Keys | Where-Object { -not $was.ContainsKey($_) })
        Changed   = @($now.Keys | Where-Object { $was.ContainsKey($_) -and $was[$_] -ne $now[$_] })
        Gone      = @($was.Keys | Where-Object { -not $now.Contains($_) } | Sort-Object)
    }
}
