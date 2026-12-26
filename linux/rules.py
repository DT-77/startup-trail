"""Loads the lists in the rules folder. Windows and Linux use the same ones, so a new clue only has to be added once."""
import json
import os
import re

FOLDER = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'rules')
MOST = 500_000      # letters of one text that are looked at


def _load(name):
    with open(os.path.join(FOLDER, name), encoding='utf-8') as file:
        return json.load(file)


RULES = _load('clues.json')
WEAK_SPOTS = _load('weak-spots.json')
CLUES = [clue for clue in RULES['clues'] if clue['on'] in ('both', 'linux')]
for _clue in CLUES:
    _clue['regex'] = re.compile(_clue['pattern'], re.I | re.M) if 'pattern' in _clue else None
_CODE = re.compile(RULES['code']['linux'], re.I | re.M)


def plain_form(text):
    """Takes out the small tricks that break up words: cu\\rl, c""url and 'cu'+'rl' all mean "curl"."""
    text = text[:MOST].replace('\\\n', ' ')
    text = re.sub(r'(?<=\w)(\'\'|""|\\(?!x[0-9a-f]{2})(?=[a-z]))(?=\w)', '', text)
    return re.sub(r'\'\s*\+\s*\'|"\s*\+\s*"', '', text)


def looks_like_code(text):
    return bool(_CODE.search(plain_form(text)))
