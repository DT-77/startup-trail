# What it catches and what it misses on Linux

Written by `python3 tests/run_tests_linux.py --save-results`. The samples are made up and harmless.

| | Alarm | Look closer | Nothing |
|---|---|---|---|
| 34 ways to hide | 20 | 11 | 3 |
| 17 innocent things | 0 | 2 | 15 |

## Ways to hide

| Way | Result |
|---|---|
| Downloads and runs a script every minute (cron) | Alarm |
| Scrambled command in a service | Alarm |
| The same, packed with gzip first | Alarm |
| Command written as hex numbers | Alarm |
| Command written backwards | Alarm |
| Scrambled command in the settings of a service | Alarm |
| Script in a temporary folder at each start | Look closer |
| Back door in .bashrc | Alarm |
| Back door when a device is plugged in (udev) | Alarm |
| Download in the welcome message (motd) | Alarm |
| Download when a desktop starts | Alarm |
| Download hook in the software installer (apt) | Alarm |
| Steals saved passwords and sends them to a chat bot | Alarm |
| Code in every program (ld.so.preload) | Look closer |
| Code in every program of one person (LD_PRELOAD) | Look closer |
| Swapped part of the sign-in (PAM) | Alarm |
| Extra part in the sign-in (PAM) | Look closer |
| Sign-in hands the password to a script | Look closer |
| Swapped SSH server | Alarm |
| Key for an account that nobody uses | Look closer |
| Reads the keyboard, from a normal folder | Look closer |
| Reads the keyboard, from a temporary folder | Alarm |
| Pretends to be a part of the kernel | Alarm |
| Runs from memory without a file | Look closer |
| Deleted its own file | Alarm |
| Waits for a secret sign in the network traffic | Look closer |
| Mines cryptocurrency from a hidden folder | Alarm |
| Copy of a tool that makes anybody administrator | Alarm |
| Collected passwords in a hidden log | Look closer |
| Nothing that is typed gets saved | Look closer |
| A pasted "I am not a robot" command | Alarm |
| Encrypted script with the password somewhere else | Missed |
| A program with a harmless name in the home folder | Missed |
| A new part of the kernel | Missed |

## Innocent things

| Thing | Result |
|---|---|
| The .bashrc of Ubuntu with a few developer tools | Nothing |
| SSH server | Nothing |
| Docker | Nothing |
| Certificate renewal | Nothing |
| Daily backup | Nothing |
| A web page that is asked every five minutes | Look closer |
| The desktop reads the keyboard | Nothing |
| NetworkManager looks at the traffic | Nothing |
| A program that was just updated | Nothing |
| An AppImage | Nothing |
| A program of a developer that is online | Nothing |
| A sign-in key of a person | Nothing |
| An untouched part of the sign-in | Nothing |
| An installer from the internet, typed last year | Look closer |
| Showing somebody your public key | Nothing |
| A list that blocks adverts | Nothing |
| Normal files in /tmp | Nothing |
