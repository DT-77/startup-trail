# What it catches and what it misses

Written by `tests\Run-Tests.ps1 -SaveResults`. The samples are made up and harmless. The hidden script only says hello.

| | Alarm | Look closer | Nothing |
|---|---|---|---|
| 26 ways to hide a script | 21 | 3 | 2 |
| 14 innocent things | 0 | 1 | 13 |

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
| A script file in a normal folder | Missed | No |
| A program file with a harmless name | Missed | No |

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
