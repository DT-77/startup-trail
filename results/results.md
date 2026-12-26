# What it catches and what it misses on Windows

Written by `tests\Run-Tests.ps1 -SaveResults`. The samples are made up and harmless. The hidden script only says hello.

| | Alarm | Look closer | Nothing |
|---|---|---|---|
| 26 ways to hide a script | 21 | 4 | 1 |
| 20 other places | 12 | 8 | 0 |
| 23 innocent things | 0 | 4 | 19 |

## Ways to hide a script

| Way | Result | Could it read the script? |
|---|---|---|
| Plain script in a variable | Alarm | Yes |
| Base64 in a variable | Alarm | Yes |
| The same, started by a scheduled task | Alarm | Yes |
| Variable asked for as %boot% | Alarm | Yes |
| Variable asked for by the start of its name | Alarm | Yes |
| Variable read straight from the registry | Alarm | Yes |
| Words broken up with ` and + | Alarm | Yes |
| PowerShell -EncodedCommand, without a variable | Look closer | Yes |
| Base64 written backwards | Alarm | Yes |
| Script written backwards | Alarm | Yes |
| Packed with gzip, then base64 | Alarm | Yes |
| Packed with deflate, then base64 | Alarm | Yes |
| XOR with a number in the command | Alarm | Yes |
| Hex numbers | Alarm | Yes |
| Letters written as numbers | Alarm | Yes |
| Junk letters inside the base64 | Alarm | Yes |
| Base64 twice | Alarm | Yes |
| Cut into three variables | Alarm | Yes |
| Cut into many numbered variables | Alarm | Yes |
| Script in a variable that no command asks for | Alarm | Yes |
| Script kept in another registry key | Alarm | No |
| Downloads its script at every start | Alarm | No |
| XOR with the number somewhere else | Look closer | No |
| Words put in order with -f | Look closer | Yes |
| A script in a folder for everybody | Look closer | No |
| A program file with a harmless name | Missed | No |

## Other places

| Place | Result |
|---|---|
| Unsigned program that starts by itself | Look closer |
| Unsigned program in a temporary folder | Alarm |
| Program whose signature is broken | Look closer |
| svchost.exe in the wrong folder | Alarm |
| Picture that is really a program | Alarm |
| Tool of Windows that is suddenly online | Look closer |
| Stealer that names browsers and a chat bot | Alarm |
| Script that reads the keyboard | Alarm |
| Browser that lets others read it | Look closer |
| Python from a made-up folder, without a window | Alarm |
| DLL straight from another computer | Look closer |
| Hidden list called WMI | Alarm |
| Stand-in for the sticky keys program | Look closer |
| Shortcut that hides its command | Alarm |
| Fake robot check in the Run box | Alarm |
| Pasted download in the address bar | Alarm |
| Fake robot check in PowerShell | Alarm |
| Tells the antivirus to look away | Look closer |
| Wipes the logs | Look closer |
| Back door in the PowerShell profile | Alarm |

## Innocent things

| Thing | Result |
|---|---|
| OneDrive | Nothing |
| Edge starting early | Nothing |
| Windows Security icon | Nothing |
| The normal desktop setting | Nothing |
| The normal sign-in setting | Nothing |
| Path and PSModulePath | Nothing |
| A web address of a proxy | Nothing |
| A sign-in token | Nothing |
| A key made of random letters | Nothing |
| A program that reads a normal variable | Nothing |
| A task that runs a batch file | Nothing |
| A task that runs an office script | Look closer |
| The Windows disk clean-up task | Nothing |
| A maker's support tool | Nothing |
| Signed setup program in a temporary folder | Nothing |
| Unsigned game | Nothing |
| Unsigned game that is online | Look closer |
| Signed program with a settings script | Nothing |
| Zip file from Downloads on the desktop | Nothing |
| Folder that was typed in the address bar | Nothing |
| Installer from the internet, typed in PowerShell | Look closer |
| Own script, typed in PowerShell | Nothing |
| Helper of an app with a scrambled command | Look closer |
