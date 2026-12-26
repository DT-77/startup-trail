#!/usr/bin/env python3
"""Plants harmless things in the real startup places of a GitHub test machine, and checks that they are found.

Only for GitHub's own machines, which are thrown away after each run. It stops anywhere else.
The planted job would only write one line of text, and it is set to 31 February, so it never runs.
"""
import base64
import os
import re
import subprocess
import sys
import time

if os.environ.get('GITHUB_ACTIONS') != 'true' or os.environ.get('RUNNER_ENVIRONMENT') != 'github-hosted':
    sys.exit('This test only runs on a machine of GitHub. It changes real startup settings.')

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHECK = os.path.join(ROOT, 'check_startup.py')
code = base64.b64encode(b"echo 'hello from the hidden script'").decode()
CRON, UNIT = '/etc/cron.d/startup-trail-test', '/etc/systemd/system/startup-trail-test.service'
wrong = 0


def check(what, answer):
    global wrong
    wrong += not answer
    print(f"  {'ok  ' if answer else 'FAIL'} {what}", flush=True)


def look(*words):
    """Runs the checker the way a person would, and gives back its answer and its report."""
    time.sleep(1)      # each report is named after its second
    done = subprocess.run(['sudo', sys.executable, '-B', CHECK, *words], capture_output=True, text=True)
    print(done.stdout, done.stderr, flush=True)
    path = re.search(r'^Report: (.+)$', done.stdout, re.M).group(1)
    return done.returncode, subprocess.run(['sudo', 'cat', path], capture_output=True, text=True).stdout


def plant(path, text):
    subprocess.run(['sudo', 'tee', path], input=text, text=True, stdout=subprocess.DEVNULL, check=True)


print('Before')
before, _ = look('--save-snapshot')
check('A fresh Linux gives no alarm', before in (0, 1))

print('Planted')
plant(CRON, f'0 0 31 2 * root echo {code} | base64 -d | sh\n')
plant(UNIT, f'[Unit]\nDescription=Harmless test\n[Service]\nType=oneshot\nExecStart=/bin/sh -c "echo {code} | base64 -d | sh"\n')
fake = subprocess.Popen(['[kworker/0:9]', '60'], executable='/usr/bin/sleep')
try:
    answer, page = look()
    check('It ends with 2, the sign for an alarm', answer == 2)
    alarms = re.findall(r'<em>Alarm</em> ([^<]*)', page)
    print('  alarms:', alarms)
    check('The job, the service and the fake part of the kernel are in', len(alarms) == 3 and any('startup-trail-test.service' in name for name in alarms) and any(str(fake.pid) in name for name in alarms))
    check('It shows the hidden script', 'hello from the hidden script' in page)
    check('The job and the service are listed as new', '<h4>New (2)</h4>' in page)
finally:
    fake.kill()
    fake.wait()
    subprocess.run(['sudo', 'rm', CRON, UNIT], check=True)

print('After')
after, page = look()
check('The alarm is gone again', after == before)
check('Nothing is new or gone', 'Nothing is different' in page)
sys.exit(1 if wrong else 0)
