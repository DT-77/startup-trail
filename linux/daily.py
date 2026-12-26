"""The automatic daily check: turns it on or off, and shows a message if something is new."""
import json
import os
import re
import subprocess
import sys

from .report import fingerprint, one_line, write

FOLDER = os.path.expanduser('~/.config/systemd/user')
NAME = 'startup-trail'


def switch(on, script):
    paths = {kind: os.path.join(FOLDER, f'{NAME}.{kind}') for kind in ('service', 'timer')}
    systemctl = ['systemctl', '--user']
    if not on:
        subprocess.run([*systemctl, 'disable', '--now', f'{NAME}.timer'], stderr=subprocess.DEVNULL)
        for path in paths.values():
            if os.path.exists(path):
                os.remove(path)
        subprocess.run([*systemctl, 'daemon-reload'])
        print('Off. The reports and the snapshot are still in the folder.')
        return 0
    if '"' in script or '%' in script or '\n' in script:
        print('Please move this folder to a place without " or % in its name first.')
        return 1
    os.makedirs(FOLDER, exist_ok=True)
    # The checker ends with 1 or 2 when it finds something. That is an answer, not a failure.
    write(paths['service'], f'[Unit]\nDescription=Looks for malware and shows a message if something is new\n\n[Service]\nType=oneshot\nExecStart="{sys.executable}" "{script}" --quiet\nSuccessExitStatus=1 2\n')
    write(paths['timer'], '[Unit]\nDescription=Looks for malware every day\n\n[Timer]\nOnCalendar=daily\nPersistent=true\nRandomizedDelaySec=10min\n\n[Install]\nWantedBy=timers.target\n')
    subprocess.run([*systemctl, 'daemon-reload'])
    done = subprocess.run([*systemctl, 'enable', '--now', f'{NAME}.timer']).returncode
    print('On. It runs once a day, or as soon as the PC is on again. Turn it off with: python3 check_startup.py --daily off' if done == 0 else 'systemd did not accept it, so the daily check is not on.')
    return done


def news(findings, seen):
    """What was not reported before. The list of old ones holds only fingerprints."""
    try:
        with open(seen, encoding='utf-8') as file:
            old = json.load(file)
    except (OSError, ValueError):
        old = []
    # A program gets another number each time it starts, so the number does not count.
    prints = [fingerprint('|'.join([found['level'], found['entry']['kind'], re.sub(r' \(number \d+\)$', '', found['entry']['name']), found['entry']['command'], found['entry']['path']])) for found in findings]
    write(seen, json.dumps(sorted({*old, *prints})))
    return [found for found, one in zip(findings, prints) if one not in old]


def tell(findings, page, seen):
    fresh = news(findings, seen)
    if not fresh:
        return
    alarms = sum(found['level'] == 'Alarm' for found in fresh)
    title = f"Startup trail: {alarms} new alarm{'s' if alarms > 1 else ''}" if alarms else f"Startup trail: {len(fresh)} new thing{'s' if len(fresh) > 1 else ''} to look at"
    text = one_line(f"{fresh[0]['entry']['kind']}: {fresh[0]['entry']['name']}. The report is {page}")
    print(title, text, sep='\n')      # this ends up in the log of the service, for PCs without a desktop
    try:
        subprocess.run(['notify-send', '--urgency=critical' if alarms else '--urgency=normal', '--', title, text.replace('<', '(').replace('&', '+')], timeout=10)
    except (OSError, subprocess.SubprocessError):
        pass
