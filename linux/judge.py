"""Follows a command to the code behind it, and judges what it finds. The list of clues is in rules/clues.json."""
import base64
import binascii
import re
import zlib

from .rules import CLUES, RULES, looks_like_code, plain_form

MOST_BYTES = 2_000_000      # a packed text may not grow bigger than this
STARTS = {'Shell history': 'Somebody typed or pasted this', 'Running program': 'This is running'}
DOUBLE = re.compile(r'\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|mp[34]|zip|csv)\s*\.(sh|py|elf|bin|run|desktop|appimage)$', re.I)


# --- Unscramble. It only ever changes text into other text. Nothing in here runs what it finds. ---------------------------

def _readable(data):
    try:
        text = data.decode('utf-8').strip('\0\ufeff')
    except UnicodeDecodeError:
        return ''
    odd = len(re.sub(r'[\t\r\n\x20-\x7e]', '', text))
    return text if len(text) >= 4 and odd / len(text) <= 0.05 else ''


def _open_bytes(data, how, hints, depth=0):
    """Gives (how, text, is it a program), or nothing if the bytes make no sense."""
    if len(data) < 4 or depth > 3:
        return None
    if data.startswith(b'\x7fELF') or data.startswith(b'MZ') and b'PE\0\0' in data[:1024]:
        return how, '', True
    text = _readable(data)
    if text:
        return how, text, False
    if data[:2] == b'\x1f\x8b' or data[0] == 0x78:
        try:
            more = zlib.decompressobj(47).decompress(data, MOST_BYTES)      # 47 means gzip or zlib, whichever it is
        except zlib.error:
            return None
        return _open_bytes(more, f'{how}, packed', hints, depth + 1)
    key = re.search(r'\^\s*(0x[0-9a-f]{1,2}|\d{1,3})\b', hints, re.I)
    if key and 0 < int(key.group(1), 0) < 256:
        number = int(key.group(1), 0)
        return _open_bytes(bytes(byte ^ number for byte in data[:200_000]), f'{how}, XOR with {number}', '', depth + 1)
    return None


def _base64(text):
    text = text.rstrip('=')
    text = text[:-1] if len(text) % 4 == 1 else text
    try:
        return base64.b64decode(text + '=' * (-len(text) % 4))
    except (binascii.Error, ValueError):
        return b''


def open_layer(text, hints):
    """Opens one layer of scrambling. Gives every readable text or hidden program that was inside."""
    plain = plain_form(text)
    found = []
    for match in list(re.finditer(r'[A-Za-z0-9+/]{24,}={0,2}', plain))[:200]:
        run = match.group()
        found.append(_open_bytes(_base64(run), 'base64', hints) or _open_bytes(_base64(run.rstrip('=')[::-1]), 'base64, written backwards', hints))
    for match in list(re.finditer(r'(?:(?:\\x|0x)?[0-9a-f]{2}[\s,]{0,2}){24,}', plain, re.I))[:200]:
        digits = re.sub(r'\\x|0x|[^0-9a-f]', '', match.group(), flags=re.I)
        found.append(_open_bytes(bytes.fromhex(digits[:len(digits) // 2 * 2]), 'hex numbers', hints))
    if not looks_like_code(plain) or re.search(r'\brev\b|\[::-1\]', hints):
        for part in [plain, *re.findall(r'"([^"]{12,})"|\'([^\']{12,})\'', plain)]:
            part = part if isinstance(part, str) else part[0] or part[1]
            if not looks_like_code(part) and looks_like_code(part[::-1]):
                found.append(('written backwards', part[::-1], False))
    return [one for one in found if one]


# --- Judge ------------------------------------------------------------------------------------------------------------

def trail(entry):
    """The whole way from a command to its code. Each step is a text, and says how we got there."""
    steps, seen = [], set()

    def add(kind, how, text, program=False, code=True):
        if program or text not in seen:
            seen.add(text)
            steps.append(dict(kind=kind, how=how, text=text, program=program, code=code, locked=False))

    if entry['command']:
        add('start', STARTS.get(entry['kind'], 'Linux starts this'), entry['command'])
    if entry['script']:
        add('file', f"Opens the script {entry['script_path']}" if entry['command'] else 'The script', entry['script'])
    hints = '\n'.join(step['text'] for step in steps)
    for step in steps:      # the list grows while we go through it
        if len(steps) > 60:
            break
        opened = open_layer(step['text'], hints)
        for how, text, program in opened:
            add('layer', f'Unscrambled ({how})', text, program, looks_like_code(text))
            hints += '\n' + text
        step['locked'] = not opened and bool(re.search(r'[A-Za-z0-9+/]{200,}', step['text']))
    return steps


def file_facts(entry):
    odd = RULES['folders']['linux']
    for path in {entry['path'], entry['script_path']} - {''}:
        name = path.rsplit('/', 1)[-1]
        if re.search(odd, path):
            yield 'folder'
        if name.startswith('.') and entry['script_path'] != path or re.search(r'/\.[^/]+$', path) and re.search(odd, path):
            yield 'hidden'
        if DOUBLE.search(name):
            yield 'double'
    if entry['online'] and re.search(odd, entry['path']):
        yield 'online'


def find_clues(steps, entry):
    code = '\n'.join(plain_form(step['text']) for step in steps if step['code'])
    # A comment in a script is not code. Without this, a manual at the top of a script would look like malware.
    code = re.sub(r'^\s*#(?!!).*$', '', code, flags=re.M)
    opened = any(step['kind'] == 'layer' and (step['code'] or step['program']) for step in steps)
    locked = any(step['locked'] and step['kind'] != 'file' for step in steps)
    facts = {*entry['facts'], *file_facts(entry)}
    if opened or locked:
        facts.add('scrambled')
    if any(step['program'] for step in steps):
        facts.add('program')
    return [clue for clue in CLUES if clue['id'] in facts or clue['regex'] and clue['regex'].search(code)]


def level_of(clues, kind):
    """Two strong clues are an alarm, and so is one that is odd enough alone. One strong clue, or two weak ones, are worth a look."""
    strong = [clue['id'] for clue in clues if clue['strong']]
    weak = len(clues) - len(strong)
    alone = {clue['id'] for clue in clues if clue.get('alone')}
    if kind == 'Shell history':
        # In a terminal it is normal to download, and many good programs are installed with a line that downloads and runs a script.
        weak = 0
        alone &= {'robot'}      # people who learn about security type back doors themselves
        if set(strong) <= {'download', 'runs-text'}:
            return 'Look closer' if len(strong) == 2 else 'Normal'
    return 'Alarm' if alone or len(strong) >= 2 else 'Look closer' if strong or weak >= 2 else 'Normal'


def shorten(step, clues):
    """Of a long script, only the lines that count are shown."""
    if step['kind'] == 'file' and len(step['text']) > 600:
        lines = [line.strip() for line in step['text'].splitlines() if not line.lstrip().startswith('#') and any(clue['regex'] and clue['regex'].search(plain_form(line)) for clue in clues)]
        if lines:
            step['text'], step['how'] = '\n'.join(lines[:8]), step['how'] + ', only the lines that count'
    return step


def find_trouble(pc):
    """Judges everything that was read. Gives back only what is worth a person's time, alarms first."""
    found = []
    for entry in pc.entries:
        steps = trail(entry)
        clues = find_clues(steps, entry)
        level = level_of(clues, entry['kind'])
        if level != 'Normal':
            found.append(dict(level=level, entry=entry, steps=[shorten(step, clues) for step in steps], clues=clues))
    return sorted(found, key=lambda one: one['level'] != 'Alarm')
