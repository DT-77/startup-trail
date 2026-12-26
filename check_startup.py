#!/usr/bin/env python3
"""Looks for malware in the places where it likes to hide on Linux, and explains what it finds on one page.

It changes nothing on the PC and never runs what it finds. It only writes in its own folder.
Ends with 0 for nothing found, 1 for something worth a look, and 2 for an alarm.
"""
import argparse
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from linux import daily, judge, read, report  # noqa: E402  (the folder has to be known first)


def main():
    words = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    words.add_argument('--save-snapshot', action='store_true', help='remember what starts with this PC now, on a day when you trust it')
    words.add_argument('--daily', choices=['on', 'off'], help='turn the automatic daily check on or off')
    words.add_argument('--quiet', action='store_true', help='for the daily check: only speak up if something is new')
    words.add_argument('--root', default='', help='read a copy of a Linux disk in this folder instead of this PC')
    asked = words.parse_args()

    if asked.daily:
        return daily.switch(asked.daily == 'on', os.path.abspath(__file__))

    say = (lambda text: None) if asked.quiet else print
    say('Reading this PC. This takes a few seconds.')
    pc = read.Pc(asked.root.rstrip('/'))
    pc.read_all()
    findings = judge.find_trouble(pc)

    snapshot = os.path.join(HERE, 'snapshot-linux.json')
    changes = report.compare(pc, snapshot)
    folder = os.path.join(HERE, 'reports')
    os.makedirs(folder, mode=0o700, exist_ok=True)
    page = os.path.join(folder, pc.time.strftime('%Y-%m-%d %H.%M.%S') + ' linux.html')
    report.write(page, report.build(pc, findings, changes))

    alarms = sum(f['level'] == 'Alarm' for f in findings)
    say(f"\nAlarm: {alarms}   Look closer: {len(findings) - alarms}   Doors to close: {len(pc.weak_spots)}   Read: {len(pc.entries)} things")
    for found in findings:
        say(f"  {found['level']}: {found['entry']['kind'].lower()} {report.one_line(found['entry']['name'])}")
    if changes:
        say(f"Since the snapshot: {len(changes['New'])} new, {len(changes['Changed'])} changed, {len(changes['Gone'])} gone")
    if pc.unread:
        say(f'Could not read: {len(pc.unread)}. The report says which.')
    say(f'Report: {page}')

    if asked.save_snapshot:
        report.write(snapshot, report.snapshot(pc))
        say(f'Snapshot saved: {snapshot}')
        if findings:
            say('Look at the findings above first. A snapshot is only useful if the PC was clean when you made it.')
    if asked.quiet:
        daily.tell(findings, page, os.path.join(folder, 'seen-linux.json'))
    return 2 if alarms else 1 if findings else 0


if __name__ == '__main__':
    sys.exit(main())
