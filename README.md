# Startup trail

Some malware never saves a program on the disk. It hides its script in a Windows setting, and one short startup line runs it again after every restart. Startup trail follows that line to the hidden script and explains it on one page.

![The report for the made-up PC. It says that one thing looks like hidden malware, and what to do now.](docs/report.png)

## Try it

It needs Windows and nothing else. This checks a made-up PC, so you can see an alarm:

```powershell
powershell -ExecutionPolicy Bypass -File .\Check-Startup.ps1 -Demo -Open
```

This checks your own PC:

```powershell
powershell -ExecutionPolicy Bypass -File .\Check-Startup.ps1 -Open
```

Run it as administrator to see every scheduled task. Add `-SaveSnapshot` on a day when you trust the PC, and later reports also show what is new.

## How it works

1. **Read.** It reads the startup entries, the startup folders, the scheduled tasks and the environment variables.
2. **Follow.** If a command asks for a variable, it reads that variable too, even if the script was cut into pieces.
3. **Unscramble.** It undoes common tricks such as base64, gzip and XOR. It only changes text into other text and never runs it.
4. **Judge.** Each clue is strong or weak. Two strong clues are an alarm. One strong clue or two weak ones are worth a look.

**Why more than one clue:** offices also start hidden PowerShell scripts, so one sign alone would raise too many false alarms.

## What it catches

| | Alarm | Look closer | Nothing |
|---|---|---|---|
| 26 ways to hide a script | 21 | 3 | 2 |
| 14 innocent things | 0 | 1 | 13 |

[The full list](results/results.md) names each one, with the two it misses. The samples are made up and harmless, and I wrote them together with the checker, so real malware will do better against it than they do.

On a real Windows 11 laptop it read 118 startup commands. It wrongly flagged one, the Windows disk clean-up task. That is repaired and now has its own test.

## Limits

- **It is not an antivirus.** It looks for hidden scripts. A normal program file with a harmless name gets past it.
- **It only reads what starts.** For code that hides inside a running program, use [Hollows Hunter](https://github.com/hasherezade/hollows_hunter).
- **It does not open script files, or look at services, WMI or browser extensions.** If a command starts a script file, it does not say what is in it.
- **It can't open everything.** Encrypted scripts stay closed. If the text is long enough, they are still flagged as scrambled.

## Your data

- It changes no settings and sends nothing. It only writes the report and the snapshot, both in its own folder.
- Variables often hold keys and passwords. The report never shows a variable unless it holds code, and the snapshot only keeps fingerprints.
- Startup commands are shown as they are when they get flagged. Read the report before you send it to anybody.

## Tests

```powershell
powershell -ExecutionPolicy Bypass -File .\tests\Run-Tests.ps1
```

The hidden script in the samples would leave a file behind if anything ever ran it, and one test makes sure that there is none. [Plant-On-GitHub.ps1](tests/Plant-On-GitHub.ps1) goes further: it puts a harmless script into the real startup places of a GitHub test machine. It refuses to run anywhere else.

Antivirus programs may react to this folder, because it holds a list of words that malware uses.

## Files

| File | What it does |
|---|---|
| `Check-Startup.ps1` | The one to run |
| `src/Read-Windows.ps1` | Reads Windows |
| `src/Unscramble.ps1` | Turns scrambled text back into readable text |
| `src/Find-Trail.ps1` | Follows the trail and holds the list of clues |
| `src/Snapshot.ps1` | Remembers a clean day |
| `src/Report.ps1` | Writes the page |

## Licence

[MIT](LICENSE)
