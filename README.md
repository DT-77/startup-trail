# Startup trail

Malware has to start again after every restart, so it always leaves a trail somewhere. Startup trail reads those places on Windows and Linux, follows each command to the code behind it, and explains what it finds on one page.

![The report for the made-up PC. It says that two things look like malware, and what to do now.](docs/report-2.png)

## Try it

**Windows.** Nothing to install. The first line checks a made-up PC, so you can see an alarm. The second one checks yours.

```powershell
powershell -ExecutionPolicy Bypass -File .\Check-Startup.ps1 -Demo -Open
```

```powershell
powershell -ExecutionPolicy Bypass -File .\Check-Startup.ps1 -Open
```

**Linux.** It needs Python 3.10 or newer, which most Linux systems already have.

```bash
sudo python3 check_startup.py
```

It also works without administrator rights, but then it sees less. The report says what it could not read.

## Let it run by itself

It then checks once a day, and only shows a message if something is new.

- **Windows:** `powershell -ExecutionPolicy Bypass -File .\Set-DailyCheck.ps1 -On`
- **Linux:** `python3 check_startup.py --daily on`

Use `-Off` or `--daily off` to stop it. On a day when you trust the PC, also run the checker with `-SaveSnapshot` or `--save-snapshot`. Later reports then list everything that is new since that day.

## What it looks for

| | Windows | Linux |
|---|---|---|
| **Starts by itself** | Startup entries and folders, scheduled tasks, services, WMI, sign-in settings, PowerShell profiles | systemd, cron, `.bashrc` and other profiles, autostart, udev, apt hooks, `ld.so.preload` |
| **Hides** | Code in variables or the registry, scrambled code, odd folders such as Temp, unsigned or changed files, fake Windows names, blanks in shortcuts | Scrambled code, `/tmp` and `/dev/shm`, programs without a file, fake kernel names, programs missing from the list |
| **Steals passwords** | Scripts and files that name browser passwords, cookies or wallets, browsers that are open to other programs, chat bots that receive the loot | The same, and changed parts of the sign-in (PAM), swapped SSH programs, sign-in keys for service accounts |
| **Reads the keyboard** | Scripts that ask Windows for each key, unknown keyboard drivers | Programs that have the keyboard open |
| **Tricks you** | Commands from fake "I am not a robot" pages, in the Run box, the address bar and PowerShell | The same, in the history of the terminal |
| **Got in through a hole** | Old WinRAR, 7-Zip and Notepad++, missing Windows updates | Waiting updates for the kernel, sudo and telnetd, the xz version with the back door |

Each clue in the report has a link to [MITRE ATT&CK](https://attack.mitre.org/), the public list of how attackers work.

## How it decides

1. **Read.** It opens everything for reading only.
2. **Follow.** If a command asks for a variable or opens a script, it reads that too.
3. **Unscramble.** It undoes base64, hex, gzip, XOR and text written backwards. It only changes text into other text and never runs it.
4. **Judge.** Two strong clues are an alarm. One strong clue or two weak ones are worth a look. A few clues, such as a fake kernel name, are so odd that one is enough.

All clues are in one file, [rules/clues.json](rules/clues.json), and both systems use it.

## What it catches

| | Alarm | Look closer | Nothing |
|---|---|---|---|
| 46 tricks on Windows | 33 | 12 | 1 |
| 34 tricks on Linux | 20 | 11 | 3 |
| 40 innocent things | 0 | 6 | 34 |

The full lists for [Windows](results/results.md) and [Linux](results/results-linux.md) name each one, with those it misses. The samples are made up, harmless, and written together with the checker, so real malware will do better against it than they do.

On a real Windows 11 laptop it read more than 800 things and raised no alarm. Four were worth a look, and all of them were harmless. On an Ubuntu inside Windows (WSL), without administrator rights, it read about 350 things and flagged none.

## Limits

- **It is not an antivirus.** Keep yours on. This one shows what an antivirus does not explain.
- **It checks when you run it, or once a day.** A thief that takes everything in one minute and deletes itself may be gone by then.
- **It does not look into memory.** Code that hides inside a normal program gets past it. [Hollows Hunter](https://github.com/hasherezade/hollows_hunter) looks there.
- **Malware with administrator rights can lie to it.** That goes for every program on the same PC.
- **It does not look at browser extensions, and encrypted scripts stay closed.**
- **Only on Debian, Ubuntu, Mint and Kali** can it check whether a system file was swapped.

## Your data

- It changes no settings and sends nothing. It only writes in its own folder. The daily check is off until you turn it on.
- Variables often hold passwords. The report never shows a variable unless it holds code, and the snapshot only keeps fingerprints.
- Commands are shown as they are when they get flagged. Read the report before you send it to anybody.

## Tests

```powershell
powershell -ExecutionPolicy Bypass -File .\tests\Run-Tests.ps1
```

```bash
python3 tests/run_tests_linux.py
```

The hidden script in the samples would leave a file behind if anything ever ran it, and one test makes sure that there is none. On GitHub, two more tests put harmless things into the real startup places of a test machine. They refuse to run anywhere else.

Antivirus programs may react to this folder, because it holds a list of words that malware uses.

## Where the ideas come from

- **Stealers:** [Microsoft on ACR Stealer](https://www.microsoft.com/en-us/security/blog/2026/07/16/acr-stealer-two-observed-intrusion-chains-amid-increased-threat-activity) and [Trend Micro on Vidar 2.0](https://www.trendmicro.com/en_gb/research/25/j/how-vidar-stealer-2-upgrades-infostealer-capabilities.html)
- **Keyloggers:** [Elastic](https://www.elastic.co/security-labs/protecting-your-devices-from-information-theft-keylogger-protection) and [MITRE](https://attack.mitre.org/detectionstrategies/DET0089)
- **Code in variables:** [Securonix on OBSCURE#BAT](https://www.securonix.com/blog/analyzing-obscurebat-threat-actors-lure-victims-into-executing-malicious-batch-scripts-to-deploy-stealthy-rootkits/)
- **Pasted commands:** [a rule by Elastic](https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/windows/execution_windows_clickfix_runmru)
- **Linux:** [Trend Micro on Quasar Linux](https://www.trendmicro.com/en_us/research/26/e/quasar-linux-qlnx-a-silent-foothold-in-the-software-supply-chain.html) and [Elastic on startup places](https://www.elastic.co/security-labs/primer-on-persistence-mechanisms)
- **Holes that are used in attacks:** the [CISA list](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)

## Files

| File | What it does |
|---|---|
| `Check-Startup.ps1`, `check_startup.py` | The ones to run, for Windows and Linux |
| `Set-DailyCheck.ps1` | Turns the daily check on or off on Windows |
| `rules/` | The clues, the old software, and the look of the page |
| `src/` | The Windows side |
| `linux/` | The Linux side |

## Licence

[MIT](LICENSE)
