"""Writes the one-page report and the snapshot. Everything from the PC goes through safe() first, because malware could put web code in a name."""
import collections
import hashlib
import html
import json
import os
import re

from .rules import FOLDER

# Programs that run now and typed commands change all the time, so the snapshot leaves them out.
NOT_KEPT = {'Running program', 'Shell history', 'System program', 'File'}

ADVICE = '''<section><h2>What to do now</h2><ol>
<li><b>Look at each alarm first.</b> If it is something that you set up yourself, you can stop here.</li>
<li><b>Take the PC off the internet.</b> Turn off Wi-Fi or pull the cable, but leave the PC on. Code in memory is gone after a restart, and so is the proof.</li>
<li><b>Keep this page.</b> Copy it to a USB stick, or take a photo of it.</li>
<li><b>Then take it out.</b> Delete the entry and the file behind it, and restart. If the malware had administrator rights, install Linux again, because it can hide from any program on the same PC.</li>
<li><b>Use another device for your accounts.</b> Change your passwords and make new SSH keys there, and choose "sign out everywhere". A stolen cookie works without the password.</li>
</ol></section>'''


def one_line(text):
    return re.sub(r'[\x00-\x1f\x7f-\x9f]', ' ', text)


def safe(text, most=700):
    cut = len(text) > most
    text = re.sub(r'[\x00-\x08\x0b-\x1f\x7f]', ' ', text[:most])
    text = re.sub(r'\bhttp(s?)(?=:)', r'hxxp\1', text, flags=re.I)      # so that nobody opens the address by accident
    return html.escape(text) + (' <i>(cut off here)</i>' if cut else '')


def _step(step):
    if step['program']:
        body = '<p class="quiet">A whole program. It is not shown or saved.</p>'
    elif step['code'] or step['kind'] != 'layer':
        body = f"<pre>{safe(step['text'])}</pre>"
    else:
        body = f"<p class=\"quiet\">{len(step['text']):,} letters, not shown. They are not readable code, and they could be a password or a key of yours.</p>"
    return f"<li><span>{safe(step['how'], 300)}</span>{body}</li>"


def _clue(clue):
    page = 'https://attack.mitre.org/techniques/' + clue['attack'].replace('.', '/') + '/'
    return f"<li>{'<b>Strong:</b>' if clue['strong'] else 'Weak:'} {clue['says']} <small><a href=\"{page}\">{clue['attack']}</a></small></li>"


def _finding(found):
    entry = found['entry']
    file = f"<p class=\"quiet\">File: {safe(entry['path'], 300)}</p>" if entry['path'] else ''
    place = '' if entry['kind'] == 'Running program' else f" in {safe(entry['place'], 300)}"
    body = f"<p>{safe(entry['detail'])}</p>" if entry['detail'] else ''
    if found['steps']:
        body += '<h4>The trail</h4><ol>' + ''.join(map(_step, found['steps'])) + '</ol>'
    return f'''<article class="{'alarm' if found['level'] == 'Alarm' else 'look'}">
<h3><em>{found['level']}</em> {safe(entry['name'], 200)}</h3>
<p class="quiet">{entry['kind']}{place}. {entry['when']}.</p>{file}
<h4>Why it is here</h4><ul>{''.join(map(_clue, found['clues']))}</ul>
{body}
</article>'''


def _changes(changes):
    if not changes:
        return '<p>There is no snapshot yet. On a day when you trust this PC, run <code>python3 check_startup.py --save-snapshot</code>. After that, this part shows only what is new.</p>'
    text = f"<p>Compared with the snapshot of {safe(changes['made'])}.</p>"
    if not changes['same_rights']:
        text += '<p>One of the two was made as administrator and the other was not, so some of this may not be new.</p>'
    if not any(changes[group] for group in ('New', 'Changed', 'Gone')):
        return text + '<p>Nothing is different.</p>'
    for group in 'New', 'Changed', 'Gone':
        if changes[group]:
            text += f'<h4>{group} ({len(changes[group])})</h4><ul>' + ''.join(f'<li>{safe(item, 300)}</li>' for item in changes[group][:100]) + '</ul>'
            text += f'<p class="quiet">And {len(changes[group]) - 100} more.</p>' if len(changes[group]) > 100 else ''
    return text


def build(pc, findings, changes):
    alarms = sum(found['level'] == 'Alarm' for found in findings)
    looks = len(findings) - alarms
    title = (f"{alarms} {'thing looks' if alarms == 1 else 'things look'} like malware" if alarms
             else f"No alarm, but {looks} {'thing is' if looks == 1 else 'things are'} worth a look" if looks
             else 'I found nothing suspicious in the places I read')
    with open(os.path.join(FOLDER, 'page.css'), encoding='utf-8') as file:
        style = file.read()
    spots = ''.join(f"<li><b>{safe(spot['name'], 100)}</b>: {safe(spot['text'], 400)}" + (f" <small><a href=\"https://www.cve.org/CVERecord?id={spot['cve']}\">{spot['cve']}</a>{', used in real attacks' if spot['exploited'] else ''}</small>" if spot['cve'] else '') + '</li>' for spot in pc.weak_spots)
    counts = ''.join(f'<li>{count} x {kind[0].lower() + kind[1:]}</li>' for kind, count in collections.Counter(entry['kind'] for entry in pc.entries).items())
    unread = ''.join(f'<li>{safe(item, 300)}</li>' for item in pc.unread)
    return f'''<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Startup trail: {title}</title>
<style>
{style}</style></head><body>
<p class="top">Startup trail for Linux</p>
<h1>{title}</h1>
<p class="quiet">Read on {pc.time:%d %B %Y, %H:%M}. Nothing on the PC was changed, and nothing that was found was run.</p>
{ADVICE if alarms else ''}
{'<section><h2>What I found</h2>' + ''.join(map(_finding, findings)) + '</section>' if findings else ''}
{f'<section><h2>Doors to close</h2><p>This is not malware. It is old software that lets malware in.</p><ul>{spots}</ul></section>' if spots else ''}
<section><h2>New since the clean day</h2>{_changes(changes)}</section>
<section><h2>What I read</h2>
<ul>{counts}</ul>
{f'<h4>What I could not read</h4><ul>{unread}</ul>' if unread else ''}
{'' if pc.admin else '<p>I ran without administrator rights, so Linux kept some things from me. Run me with sudo to see them all.</p>'}
{f'<p>{pc.missing_check}</p>' if pc.missing_check else ''}
<p>I trust files that only an administrator can change. I did not look at browser extensions or into the memory of running programs. A clean page means that I found nothing. It does not mean that there is nothing.</p>
</section>
</body></html>
'''


# --- Files that this checker writes -------------------------------------------------------------------------------------

def write(path, text):
    """Writes a new file first and then puts it in place. If somebody left a link there, the link is replaced and not followed."""
    fresh = f'{path}.{os.getpid()}.new'
    with os.fdopen(os.open(fresh, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w', encoding='utf-8') as file:
        file.write(text)
    os.replace(fresh, path)


# The snapshot. Commands can hold passwords, so it keeps a fingerprint of each one, and never the text itself.

def fingerprint(text):
    return hashlib.sha256(text.encode('utf-8', 'replace')).hexdigest()


def _prints(pc):
    return {f"{entry['kind']} | {entry['place']} | {entry['name']}": fingerprint(entry['command'] + entry['script'] + entry['detail'])
            for entry in pc.entries if entry['kind'] not in NOT_KEPT}


def snapshot(pc):
    return json.dumps({'Made': pc.time.strftime('%d %B %Y, %H:%M'), 'Admin': pc.admin, 'Items': _prints(pc)}, indent=1)


def compare(pc, path):
    if not os.path.exists(path):
        return None
    try:
        with open(path, encoding='utf-8') as file:
            old = json.load(file)
        before, now = old['Items'], _prints(pc)
    except (ValueError, KeyError) as error:
        raise SystemExit(f"The snapshot {path} can't be read. If you can't explain that, treat it as a warning. ({error})")
    return dict(made=old['Made'], same_rights=old['Admin'] == pc.admin, New=[item for item in now if item not in before],
                Changed=[item for item in now if item in before and now[item] != before[item]], Gone=[item for item in before if item not in now])
