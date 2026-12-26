# Loads the lists in the rules folder. Windows and Linux use the same ones, so a new clue only has to be added once.

function Read-Json ([string]$Name) { [IO.File]::ReadAllText("$PSScriptRoot\..\rules\$Name") | ConvertFrom-Json }

$Rules     = Read-Json 'clues.json'
$WeakSpots = Read-Json 'weak-spots.json'
$ClueList  = @($Rules.clues | Where-Object on -in 'both', 'windows')
