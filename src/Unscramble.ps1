# Turns scrambled text back into readable text. It only ever changes text into other text. Nothing in here runs what it finds.

$MaxText  = 500000     # letters of one text that are looked at
$MaxBytes = 2MB        # a packed text may not grow bigger than this
$Patience = [TimeSpan]::FromSeconds(2)

# Every place where a pattern fits. Stops after two seconds, so that a text made to be slow can't hang the check.
function Find-All ([string]$Text, [string]$Pattern) {
    try { [regex]::new($Pattern, 'IgnoreCase', $Patience).Matches($Text) | Select-Object -First 200 }
    catch { Write-Warning 'One text took too long to search, so part of it was skipped.' }
}

function Test-Pattern ([string]$Text, [string]$Pattern) {
    try { [regex]::IsMatch($Text, $Pattern, 'IgnoreCase', $Patience) }
    catch { Write-Warning 'One text took too long to search, so part of it was skipped.'; $false }
}

# Takes out the small tricks that break up words: po`wer, p^ower and 'po'+'wer' all mean "power".
function Get-PlainForm ([string]$Text) {
    if ($Text.Length -gt $MaxText) { $Text = $Text.Substring(0, $MaxText) }
    $Text = $Text -replace '`(?=\S)', '' -replace '\^(?=\S)', ''
    $Text -replace "'\s*\+\s*'", '' -replace '"\s*\+\s*"', ''
}

# Does this look like code that somebody could run? A path such as C:\Windows\WindowsPowerShell does not.
function Test-Code ([string]$Text) {
    $words = @(
        '\b(powershell|pwsh)(\.exe)?["'']?\s+[-/"''&{$(]'
        '\bcmd(\.exe)?["'']?\s+/[a-z]\b'
        '\b(mshta|wscript|cscript|rundll32|regsvr32)(\.exe)?["'']?\s+\S'
        '\b(invoke|start|new|get|set|write|add|out|import)-[a-z]{3,}'
        '(?<![\w\\/.-])(iex|iwr|irm|saps)(?![\w\\/.])'
        '\[(system\.|convert\]|char\]|byte\[|text\.|reflection\.|io\.|environment\]|scriptblock\]|activator\])'
        '\$\w+\s*=\s*\S'
        '\bfunction\s+[\w-]+\s*[({]'
        '\b(createobject|activexobject)\s*\('
    ) -join '|'
    Test-Pattern (Get-PlainForm $Text) $words
}

# Bytes to text. Gives nothing if the result is not at least 95% normal letters, because then it was not text.
function ConvertTo-Readable ([byte[]]$Bytes) {
    foreach ($kind in [Text.Encoding]::Unicode, [Text.Encoding]::UTF8) {
        $text = $kind.GetString($Bytes).Trim([char]0xFEFF, [char]0)
        if ($text.Length -lt 4) { continue }
        $odd = ($text -replace '[\t\r\n\x20-\x7E]', '').Length
        if ($odd / $text.Length -le 0.05) { return $text }
    }
}

# A Windows program starts with "MZ", and says further on where its second mark, "PE", is.
function Test-Program ([byte[]]$Bytes) {
    if ($Bytes.Length -lt 70 -or $Bytes[0] -ne 0x4D -or $Bytes[1] -ne 0x5A) { return $false }
    $mark = [BitConverter]::ToInt32($Bytes, 0x3C)
    $mark -gt 0 -and $mark -lt $Bytes.Length - 1 -and $Bytes[$mark] -eq 0x50 -and $Bytes[$mark + 1] -eq 0x45
}

# Unpacks gzip or deflate. Stops at the limit, because a tiny packed text can grow until the memory is full.
function Expand-Bytes ([byte[]]$Bytes, [string]$Kind, [int]$Skip) {
    $in = $pack = $null
    $out = New-Object IO.MemoryStream
    try {
        $in     = New-Object IO.MemoryStream (, $Bytes)
        $in.Position = $Skip
        $pack   = New-Object "IO.Compression.$Kind" ($in, [IO.Compression.CompressionMode]::Decompress)
        $buffer = New-Object byte[] 65536
        while ($out.Length -lt $MaxBytes -and ($count = $pack.Read($buffer, 0, $buffer.Length)) -gt 0) { $out.Write($buffer, 0, $count) }
    }
    catch { Write-Verbose 'Not packed after all, or cut off. What did come out is still used.' }
    finally { if ($pack) { $pack.Dispose() }; if ($in) { $in.Dispose() } }
    , $out.ToArray()
}

# Tries to make sense of bytes. Hints is all the text seen so far, because the command often says how its text was scrambled.
function Open-Bytes ([byte[]]$Bytes, [string]$Hints, [string]$How, [int]$Depth = 0) {
    if (-not $Bytes -or $Bytes.Length -lt 4 -or $Depth -gt 3) { return }
    if (Test-Program $Bytes) { return [pscustomobject]@{ How = $How; Text = ''; Program = $true } }
    $text = ConvertTo-Readable $Bytes
    if ($text) { return [pscustomobject]@{ How = $How; Text = $text; Program = $false } }

    if ($Bytes[0] -eq 0x1F -and $Bytes[1] -eq 0x8B) {
        return Open-Bytes (Expand-Bytes $Bytes 'GZipStream' 0) $Hints "$How, packed with gzip" ($Depth + 1)
    }
    if ($Hints -match 'deflate|zlib') {
        foreach ($skip in 0, 2) {
            $found = Open-Bytes (Expand-Bytes $Bytes 'DeflateStream' $skip) $Hints "$How, packed with deflate" ($Depth + 1)
            if ($found) { return $found }
        }
    }
    if ($Depth -lt 3 -and $Hints -match '-bxor\s*\(?\s*(0x[0-9a-f]{1,2}|\d{1,3})\b' -and [int]$Matches[1] -in 1..255) {
        $key  = [int]$Matches[1]
        $size = [math]::Min($Bytes.Length, 200000)
        $new  = New-Object byte[] $size
        for ($i = 0; $i -lt $size; $i++) { $new[$i] = $Bytes[$i] -bxor $key }
        return Open-Bytes $new '' "$How, XOR with $key" ($Depth + 1)
    }
}

function ConvertFrom-Base64 ([string]$Text) {
    $Text = $Text.TrimEnd('=')
    if ($Text.Length % 4 -eq 1) { $Text = $Text.Substring(0, $Text.Length - 1) }
    try { , [Convert]::FromBase64String($Text.PadRight([math]::Ceiling($Text.Length / 4) * 4, '=')) }
    catch { Write-Verbose 'Not base64 after all.' }
}

function Get-Backwards ([string]$Text) {
    $letters = $Text.ToCharArray()
    [array]::Reverse($letters)
    -join $letters
}

# Opens one layer of scrambling. Gives every readable text or hidden program that was inside.
function Open-Layer ([string]$Text, [string]$Hints) {
    $plain = Get-PlainForm $Text

    # Base64 is the usual one: letters and digits without spaces. Some malware also writes it backwards.
    $runs   = @(Find-All $plain '[A-Za-z0-9+/]{24,}={0,2}' | ForEach-Object Value)
    $joined = $plain -replace '\s', ''
    if ($joined -match '^[A-Za-z0-9+/]{24,}={0,2}$') { $runs = @($joined) }
    foreach ($run in $runs) {
        $found = Open-Bytes (ConvertFrom-Base64 $run) $Hints 'base64'
        if (-not $found) { $found = Open-Bytes (ConvertFrom-Base64 (Get-Backwards $run.TrimEnd('='))) $Hints 'base64, written backwards' }
        $found
    }

    # Two hex digits for each letter, such as 69 65 78.
    foreach ($match in Find-All $plain '(?:(?:0x)?[0-9a-f]{2}[\s,;:-]{0,2}){24,}') {
        $digits = $match.Value -replace '0x', '' -replace '[^0-9a-f]', ''
        $bytes  = New-Object byte[] ([math]::Floor($digits.Length / 2))
        for ($i = 0; $i -lt $bytes.Length; $i++) { $bytes[$i] = [Convert]::ToByte($digits.Substring($i * 2, 2), 16) }
        Open-Bytes $bytes $Hints 'hex numbers'
    }

    # One number for each letter, such as 105,101,120 or [char]105+[char]101+[char]120.
    $lists = @(Find-All $plain '(?:\d{2,3}[\s,;]{1,3}){15,}\d{2,3}' | ForEach-Object { , ($_.Value -split '\D+') })
    $chars = @(Find-All $plain '\[char\]\s*\(?\s*(0x[0-9a-f]{2}|\d{2,3})' | ForEach-Object { [int]$_.Groups[1].Value })
    if ($chars.Count -ge 8) { $lists += , $chars }
    foreach ($list in $lists) {
        if (@($list | Where-Object { [int]$_ -gt 255 })) { continue }
        Open-Bytes ([byte[]]$list) $Hints 'letters written as numbers'
    }

    if (Test-Code $plain) { return }

    # Junk letters that the command takes out again, such as .Replace('#','A').
    foreach ($match in Find-All $Hints "(?:\.replace\(|-c?replace)\s*'([^']{1,10})'\s*,\s*'([^']{0,10})'") {
        if ($plain.Contains($match.Groups[1].Value)) {
            [pscustomobject]@{ How = 'junk letters'; Text = $plain.Replace($match.Groups[1].Value, $match.Groups[2].Value); Program = $false }
        }
    }

    $backwards = Get-Backwards $plain
    if ($plain.Length -ge 12 -and (Test-Code $backwards)) {
        [pscustomobject]@{ How = 'written backwards'; Text = $backwards; Program = $false }
    }
}

# A long run of letters without a space that nothing above could open.
function Test-Scrambled ([string]$Text) { Test-Pattern ((Get-PlainForm $Text) -replace '\s', '') '[A-Za-z0-9+/=]{200,}' }
