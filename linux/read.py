"""Reads what starts with Linux, what runs now, and what was typed. Everything is opened for reading only."""
import datetime
import glob
import hashlib
import ipaddress
import os
import re
import stat
import subprocess

from .rules import RULES, WEAK_SPOTS, looks_like_code

AT_START, AT_LOGIN = 'When the PC starts', 'At sign-in'

# Files that start by themselves and that are scripts from top to bottom.
SCRIPTS = {
    '/etc/rc.local': AT_START, '/etc/rc.d/rc.local': AT_START, '/etc/init.d/*': AT_START,
    '/etc/cron.hourly/*': 'Every hour', '/etc/cron.daily/*': 'Every day', '/etc/cron.weekly/*': 'Every week', '/etc/cron.monthly/*': 'Every month',
    '/etc/profile': AT_LOGIN, '/etc/profile.d/*': AT_LOGIN, '/etc/bash.bashrc': AT_LOGIN, '/etc/bashrc': AT_LOGIN,
    '/etc/zsh/*': AT_LOGIN, '/etc/zshrc': AT_LOGIN, '/etc/environment': AT_LOGIN, '/etc/X11/Xsession.d/*': AT_LOGIN,
    '/etc/update-motd.d/*': AT_LOGIN, '/etc/NetworkManager/dispatcher.d/*': 'When the network changes',
    '/etc/systemd/system-generators/*': AT_START, '/usr/local/lib/systemd/system-generators/*': AT_START,
    '/etc/modules-load.d/*': AT_START, '/etc/modprobe.d/*': AT_START,
    '/etc/apt/apt.conf.d/*': 'When software is installed', '/etc/udev/rules.d/*': 'When a device is plugged in',
}
HOME_SCRIPTS = ['.bashrc', '.bash_profile', '.bash_login', '.bash_logout', '.profile', '.zshrc', '.zshenv', '.zprofile', '.zlogin',
                '.xprofile', '.xinitrc', '.xsession', '.config/fish/config.fish', '.ssh/rc']
UNITS = ['/etc/systemd/system', '/run/systemd/system', '/usr/local/lib/systemd/system', '/usr/lib/systemd/system', '/lib/systemd/system',
         '/etc/systemd/user', '/usr/lib/systemd/user']

# Programs whose job it is to read the keyboard, or to look at the network traffic.
KEY_READERS = {'Xorg', 'X', 'Xwayland', 'gnome-shell', 'kwin_wayland', 'kwin_x11', 'systemd-logind', 'elogind', 'upowerd', 'acpid', 'sway', 'weston',
               'Hyprland', 'labwc', 'wayfire', 'cosmic-comp', 'keyd', 'thermald', 'triggerhappy', 'thd', 'inputattach', 'cage', 'niri', 'river'}
NET_READERS = {'NetworkManager', 'wpa_supplicant', 'dhclient', 'dhcpcd', 'udhcpc', 'systemd-networkd', 'systemd-network', 'tcpdump', 'dumpcap', 'wireshark',
               'tshark', 'suricata', 'snort', 'zeek', 'lldpd', 'arpwatch', 'keepalived', 'hostapd', 'iwd', 'connmand', 'avahi-autoipd', 'ntopng'}

# Files that malware likes to replace, because they see every password or can hide a program.
PRECIOUS = ['/usr/sbin/sshd', '/usr/bin/ssh', '/usr/bin/sudo', '/usr/bin/su', '/usr/bin/login', '/usr/bin/passwd', '/usr/bin/ps', '/usr/bin/ls',
            '/usr/bin/ss', '/usr/bin/netstat', '/usr/bin/lsof', '/usr/bin/top', '/usr/bin/find', '/usr/bin/bash', '/usr/bin/crontab']
PAM_FOLDERS = ['/usr/lib/security', '/usr/lib64/security', '/lib/security', '/lib64/security', '/usr/lib/*/security', '/lib/*/security']

TRUSTED = re.compile(r'^/(usr/(?!local/)|bin/|sbin/|lib(32|64|x32)?/|opt/|snap/|nix/|var/lib/(flatpak|snapd|docker|containerd)/)')
RUNNERS = re.compile(r'^(ba|da|z|k|fi)?sh$|^(python|perl|ruby|node|php|lua)[\d.]*$|^env$|^sudo$|^nohup$|^setsid$')


def plain_path(path):
    """/bin/ps and /usr/bin/ps are the same file on a modern Linux, but the package list may use either name."""
    return re.sub(r'^/(bin|sbin|lib|lib32|lib64|libx32)/', r'/usr/\1/', path)


class Pc:
    def __init__(self, root=''):
        self.root = root                      # empty for this PC, or a folder with a copy of a Linux disk
        self.time = datetime.datetime.now()
        self.admin = hasattr(os, 'geteuid') and os.geteuid() == 0
        self.entries, self.unread, self.weak_spots = [], [], []
        self.missing_check = ''

    # --- Small helpers ---------------------------------------------------------------------------------------------

    def add(self, kind, place, name, command, when, **more):
        entry = dict(kind=kind, place=place, name=name, command=command, when=when, path='', online=False, script_path='', script='', facts=[], detail='')
        entry.update(more)
        self.entries.append(entry)
        return entry

    def closed(self, path):
        if path not in self.unread:
            self.unread.append(path)

    def text(self, path, most=1_000_000, raw=False):
        """A file as text. Only normal files, because reading a pipe or a device could wait forever."""
        try:
            if not stat.S_ISREG(os.stat(self.root + path).st_mode):
                return None
            with open(self.root + path, 'rb') as file:
                data = file.read(most)
            return data if raw else data.decode('utf-8', 'replace')
        except PermissionError:
            if not path.startswith('/proc/'):      # those are counted together
                self.closed(path)
        except OSError:
            pass
        return None

    def names(self, folder):
        try:
            return sorted(os.listdir(self.root + folder))
        except PermissionError:
            self.closed(folder)
        except OSError:
            pass
        return []

    def find(self, pattern):
        folder, name = os.path.split(pattern)
        if '*' in folder:
            return sorted(path[len(self.root):] for path in glob.glob(self.root + pattern))
        if '*' not in name:
            return [pattern] if os.path.lexists(self.root + pattern) else []
        return [f'{folder}/{one}' for one in self.names(folder) if one != 'README' and not one.endswith(('.dpkg-dist', '.dpkg-old', '.placeholder'))]

    def link(self, path):
        try:
            return os.readlink(self.root + path)
        except PermissionError:
            return None
        except OSError:
            return ''

    def run(self, *command):
        """Only for tools of Linux itself, never for something that was found."""
        if self.root:
            return ''
        try:
            clean = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'}
            return subprocess.run(command, capture_output=True, text=True, timeout=30, env=clean, stdin=subprocess.DEVNULL).stdout
        except (OSError, subprocess.SubprocessError):
            return ''

    def homes(self):
        people = []
        for line in (self.text('/etc/passwd') or '').splitlines():
            part = line.split(':')
            if len(part) == 7 and part[2].isdigit() and part[5] not in ('', '/') and os.path.isdir(self.root + part[5]):
                if not self.can_read(part[5]):
                    self.closed(f'{part[5]} (the home folder of {part[0]})')
                    continue
                people.append(dict(name=part[0], id=int(part[2]), home=part[5].rstrip('/'), shell=part[6]))
        return people

    # --- What starts by itself -------------------------------------------------------------------------------------

    def read_all(self):
        self.read_units()
        self.read_cron()
        self.read_scripts()
        self.read_homes()
        self.read_sign_in()
        self.read_running()
        self.read_hidden()
        self.read_hosts()
        self.add_files()
        self.read_weak_spots()

    def read_units(self):
        folders = UNITS + [f"{person['home']}/.config/systemd/user" for person in self.homes()]
        done = set()
        for folder in folders:
            for name in self.names(folder):
                paths = [f'{folder}/{name}'] if name.endswith('.service') else self.find(f'{folder}/{name}/*.conf') if name.endswith('.service.d') else []
                for path in paths:
                    real = os.path.realpath(self.root + path)
                    text = None if real in done else self.text(path)
                    done.add(real)
                    if not text:
                        continue
                    lines = re.findall(r'^\s*(Exec\w+|Environment)\s*=\s*(.+)$', text.replace('\\\n', ' '), re.M)
                    command = '\n'.join(value.strip() if key == 'Environment' else value.lstrip('-@:+!| ').strip() for key, value in lines if key != 'Environment' or 'LD_' in value or len(value) > 60)
                    if command:
                        timer = os.path.exists(self.root + path[:-8] + '.timer')
                        self.add('Service', folder, name if name.endswith('.service') else f'{name}/{os.path.basename(path)}', command, 'On a schedule' if timer else AT_START)

    def read_cron(self):
        tables = [(path, True) for path in ['/etc/crontab', *self.find('/etc/cron.d/*'), '/etc/anacrontab']]
        for folder in '/var/spool/cron/crontabs', '/var/spool/cron':
            tables += [(f'{folder}/{name}', False) for name in self.names(folder) if name not in ('crontabs', 'atjobs', 'atspool')]
        for path, has_user in tables:
            settings = []
            for number, line in enumerate((self.text(path) or '').splitlines(), 1):
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                if re.match(r'^\w+\s*=', line):
                    if 'LD_' in line:
                        settings.append(line)
                    continue
                parts = line.split(None, 1 if line.startswith('@') else 3 if 'anacron' in path else 5)
                if len(parts) < 2:
                    continue
                command = parts[-1]
                if has_user and 'anacron' not in path:
                    command = command.split(None, 1)[-1]
                self.add('Scheduled task', path, f'Line {number}', '\n'.join([command, *settings]), AT_START if line.startswith('@reboot') else 'On a schedule')
        for path in self.find('/var/spool/cron/atjobs/*'):
            # An "at" job starts with a copy of all settings of the person, and the real command comes at the end.
            text = self.text(path)
            if text:
                self.add('Scheduled task', '/var/spool/cron/atjobs', os.path.basename(path), text.strip().split('}\n')[-1], 'Once, later')

    def read_scripts(self):
        for pattern, when in SCRIPTS.items():
            for path in self.find(pattern):
                text = self.text(path)
                if not text:
                    continue
                if '/udev/' in path:
                    text = '\n'.join(re.findall(r'RUN(?:\{\w+\})?\s*\+?=\s*"([^"]+)"', text))
                if '/apt.conf.d/' in path:
                    text = '\n'.join(line for line in text.splitlines() if 'nvoke' in line)
                if text:
                    self.add('Startup script', os.path.dirname(path), os.path.basename(path), '', when, path=path, script_path=path, script=text)
        for path in self.find('/etc/xdg/autostart/*.desktop'):
            self.add_desktop(path)
        for line in (self.text('/etc/ld.so.preload') or '').split():
            self.add('Preload list', '/etc/ld.so.preload', line, line, 'Each time a program starts', path=line, facts=['preload-file'])

    def add_desktop(self, path):
        lines = re.findall(r'^Exec\s*=\s*(.+)$', self.text(path) or '', re.M)
        if lines:
            self.add('Startup entry', os.path.dirname(path), os.path.basename(path), '\n'.join(lines), AT_LOGIN)

    def read_homes(self):
        for person in self.homes():
            home = person['home']
            for name in HOME_SCRIPTS:
                text = self.text(f'{home}/{name}')
                if text:
                    self.add('Startup script', home, name, '', AT_LOGIN, script_path=f'{home}/{name}', script=text)
            for path in self.find(f'{home}/.config/autostart/*.desktop'):
                self.add_desktop(path)
            for path in self.find(f'{home}/.config/autostart-scripts/*'):
                self.add('Startup entry', os.path.dirname(path), os.path.basename(path), path, AT_LOGIN)

            for name in 'authorized_keys', 'authorized_keys2':
                for number, line in enumerate((self.text(f'{home}/.ssh/{name}') or '').splitlines(), 1):
                    key = re.search(r'((?:sk-)?(?:ssh|ecdsa)-\S+)\s+(\S+)', line)
                    if key and not line.lstrip().startswith('#'):
                        # Accounts below 1000 belong to services. Apart from the administrator, nobody signs in with them.
                        odd = 0 < person['id'] < 1000
                        self.add('Sign-in key', f'{home}/.ssh/{name}', f"Line {number}, for {person['name']}", '', 'When somebody signs in from outside',
                                 facts=['service-key'] if odd else [], detail=f"A key of the type {key.group(1)} that ends in {key.group(2)[-12:]} can sign in as {person['name']}.")

            for name in '.bash_history', '.zsh_history':
                if self.link(f'{home}/{name}') == '/dev/null':
                    self.add('Shell history', home, name, '', 'Always', facts=['traces'], detail=f'{home}/{name} leads to nowhere, so nothing that is typed gets saved.')
                    continue
                for number, line in enumerate((self.text(f'{home}/{name}') or '').splitlines(), 1):
                    line = re.sub(r'^: \d+:\d+;', '', line)
                    if len(line) > 15 and looks_like_code(line):
                        self.add('Shell history', f'{home}/{name}', f'Line {number}', line, 'Typed or pasted by somebody')

    def read_sign_in(self):
        """PAM decides who may sign in, so it sees every password. Malware adds a part of its own or swaps a real one."""
        for path in [*self.find('/etc/pam.d/*'), '/etc/pam.conf']:
            for number, line in enumerate((self.text(path) or '').splitlines(), 1):
                if not line.lstrip().startswith('#') and 'pam_exec.so' in line:
                    self.add('Sign-in rule', path, f'Line {number}', line.strip(), 'Each time somebody signs in')
        done = set()
        for folder in PAM_FOLDERS:
            for path in self.find(f'{folder}/*.so'):
                if plain_path(path) not in done:
                    done.add(plain_path(path))
                    self.add('Sign-in part', os.path.dirname(path), os.path.basename(path), '', 'Each time somebody signs in', path=path, check='owner')
        for path in PRECIOUS:
            if os.path.exists(self.root + path):
                self.add('System program', os.path.dirname(path), os.path.basename(path), '', 'When it is used', path=path, check='changed')

    # --- What runs now ---------------------------------------------------------------------------------------------

    def read_running(self):
        listed = {int(name) for name in self.names('/proc') if name.isdigit()}
        if not listed:
            return
        online, raw = self.read_connections()
        mine, pid = set(), 0 if self.root else os.getpid()
        while pid and pid not in mine:
            mine.add(pid)
            pid = int((re.search(r'^PPid:\s*(\d+)', self.text(f'/proc/{pid}/status') or '', re.M) or [0, 0])[1])

        closed = 0
        for pid in sorted(listed - mine):
            command = (self.text(f'/proc/{pid}/cmdline') or '').replace('\0', ' ').strip()
            short = (self.text(f'/proc/{pid}/comm') or '').strip()
            if not command:
                continue                      # a real part of the kernel, or a program that has just ended
            exe = self.link(f'/proc/{pid}/exe')
            if exe is None:
                closed += 1
            exe = exe or ''
            path = exe.replace(' (deleted)', '')
            name = os.path.basename(path) or short
            facts = []
            if exe.startswith('/memfd:') and 'runc_cloned' not in exe:      # Docker starts itself this way
                facts.append('memory-only')
            elif exe.endswith('(deleted)') and not TRUSTED.match(path):     # after an update, a normal program looks like this too
                facts.append('deleted')
            if re.match(r'^\[.+\]', command) or re.match(r'^(kworker|ksoftirqd|kthreadd|rcu_\w+|migration)\b', command):
                facts.append('fake-kernel')
            handles = [self.link(f'/proc/{pid}/fd/{number}') or '' for number in self.fds(pid)]
            sockets = {handle[8:-1] for handle in handles if handle.startswith('socket:[')}
            if any(handle.startswith('/dev/input/event') for handle in handles) and not (name in KEY_READERS and TRUSTED.match(path)):
                facts.append('reads-keys')
            if sockets & raw and not (name in NET_READERS and TRUSTED.match(path)):
                facts.append('raw')
            loaded = re.search(r'(?:^|\0)LD_PRELOAD=([^\0]+)', self.text(f'/proc/{pid}/environ') or '') if self.can_read(f'/proc/{pid}/environ') else None
            if loaded and re.search(RULES['folders']['linux'], loaded.group(1)):
                command += f'\nLD_PRELOAD={loaded.group(1)}'
            self.add('Running program', 'Right now', f'{short} (number {pid})', command, 'Running now', path=path, online=bool(sockets & online), facts=facts, pid=pid)
        if closed:
            self.unread.append(f'{closed} running programs of other people (only an administrator can see them)')
        self.read_unlisted(listed)

    def can_read(self, path):
        return os.access(self.root + path, os.R_OK)

    def fds(self, pid):
        try:
            return os.listdir(f'{self.root}/proc/{pid}/fd')
        except OSError:
            return []

    def read_connections(self):
        """The socket numbers that are connected to the internet, and those that look at all traffic."""
        online = set()
        for name in 'tcp', 'tcp6':
            for line in (self.text(f'/proc/net/{name}') or '').splitlines()[1:]:
                part = line.split()
                if len(part) > 9 and part[3] == '01':
                    digits = bytes.fromhex(part[2].split(':')[0])
                    address = ipaddress.ip_address(b''.join(digits[i:i + 4][::-1] for i in range(0, len(digits), 4)))
                    address = getattr(address, 'ipv4_mapped', None) or address
                    if address.is_global:
                        online.add(part[9])
        raw = {line.split()[8] for line in (self.text('/proc/net/packet') or '').splitlines()[1:] if len(line.split()) > 8}
        return online, raw

    def read_unlisted(self, listed):
        """Some malware takes itself out of the list of programs. Asking for each number one by one still finds it."""
        if self.root:
            return
        strange = [pid for pid in range(1, min(max(listed) + 1, 400_000)) if pid not in listed and self.leads(pid)]
        now = {int(name) for name in self.names('/proc') if name.isdigit()}
        for pid in strange:
            if pid not in now and self.leads(pid):
                self.add('Running program', 'Right now', f'Number {pid}', '', 'Running now', facts=['unlisted'], detail=f'Program number {pid} runs, but the list of programs leaves it out.')

    def leads(self, pid):
        if not os.path.exists(f'/proc/{pid}'):
            return False
        try:      # a thread of a normal program has a number of its own too, and is not in the list either
            with open(f'/proc/{pid}/status') as file:
                return re.search(r'^Tgid:\s*(\d+)', file.read(), re.M).group(1) == str(pid)
        except (OSError, AttributeError):
            return False

    # --- Files -----------------------------------------------------------------------------------------------------

    def read_hidden(self):
        normal = re.compile(r'^\.(X\d+-lock|X11-unix|ICE-unix|XIM-unix|font-unix|Test-unix|mount_.*|org\.chromium\..*|com\.google\..*)$')
        for folder in '/tmp', '/var/tmp', '/dev/shm', '/var/log', '/run', '/etc':
            for name in self.names(folder):
                path = f'{folder}/{name}'
                try:
                    info = os.lstat(self.root + path)
                except OSError:
                    continue
                if not stat.S_ISREG(info.st_mode):
                    continue
                runs = bool(info.st_mode & 0o111)
                facts = []
                if info.st_mode & stat.S_ISUID and folder != '/etc':
                    facts.append('suid')
                if name.startswith('.') and not (normal.match(name) and folder != '/var/log') and (folder == '/var/log' or runs):
                    facts.append('hidden')
                if folder == '/dev/shm' and runs or 'hidden' in facts and folder != '/etc':
                    facts.append('folder')
                if facts:
                    self.add('File', folder, name, '', 'Not running by itself, as far as I can see', path=path, facts=facts, detail=f'{path}, {info.st_size} bytes')

    def read_hosts(self):
        for line in (self.text('/etc/hosts') or '').splitlines():
            line = line.split('#')[0].strip()
            if re.match(r'^[\d:]', line) and re.search(RULES['securitySites'], line, re.I):
                self.add('Protection', '/etc/hosts', 'Changed address', '', 'Always', facts=['hosts'], detail=line)

    def file_of(self, command):
        """The file that a command really starts. For "python3 /tmp/a.py" that is /tmp/a.py."""
        for word in re.findall(r'"[^"]*"|\'[^\']*\'|\S+', command.split('\n')[0]):
            word = word.strip('"\'')
            if word.startswith('-') or '=' in word or RUNNERS.match(os.path.basename(word)):
                continue
            return os.path.normpath(word) if word.startswith('/') else ''
        return ''

    def add_files(self):
        for entry in self.entries:
            file = self.file_of(entry['command']) if entry['command'] else ''
            if entry['kind'] == 'Shell history':
                continue
            entry['path'] = entry['path'] or file
            if file and not entry['script_path'] and not TRUSTED.match(file):
                data = self.text(file, raw=True)
                if data and b'\0' not in data[:4096]:
                    entry['script_path'], entry['script'] = file, data.decode('utf-8', 'replace')
            # A program that sits outside the places of the system, or that has no file any more.
            if entry['path'] and (entry.get('pid') or entry['kind'] != 'File') and not entry['script'] and not TRUSTED.match(entry['path']):
                entry['facts'] = entry['facts'] + self.find_words(f"/proc/{entry['pid']}/exe" if entry.get('pid') and not self.root else entry['path'])
        self.check_packages()

    def find_words(self, path):
        data = self.text(path, most=40_000_000, raw=True) or b''
        if not data.startswith(b'\x7fELF'):
            return []
        data = data.lower()
        return [clue for clue, groups in RULES['fileWords'].items() if all(any(word.lower().encode() in data for word in group) for group in groups)]

    def check_packages(self):
        """Debian, Ubuntu, Mint and Kali remember which package each file came from, and what it looked like."""
        wanted = {plain_path(entry['path']): entry for entry in self.entries if entry.get('check')}
        lists = self.find('/var/lib/dpkg/info/*.list')
        if not lists:
            self.missing_check = 'This Linux has no list of packages that I can read, so I did not check whether system files were swapped.'
            return
        owner, moved = {}, {}
        for line in (self.text('/var/lib/dpkg/diversions') or '').splitlines():
            moved[plain_path(line)] = True      # another package swapped this file on purpose
        for path in lists:
            for line in (self.text(path, 50_000_000) or '').split('\n'):
                if plain_path(line) in wanted:
                    owner[plain_path(line)] = path[:-5] + '.md5sums'
        for path, entry in wanted.items():
            if path not in owner:
                if entry['check'] == 'owner':
                    entry['facts'].append('no-package')
                    entry['detail'] = f"{entry['path']} is not from any installed package."
                continue
            sums = {plain_path('/' + line[34:]): line[:32] for line in (self.text(owner[path], 50_000_000) or '').splitlines()}
            data = self.text(entry['path'], 100_000_000, raw=True)
            if data and path in sums and path not in moved and hashlib.md5(data).hexdigest() != sums[path]:
                entry['facts'].append('changed')
                entry['detail'] = f"{entry['path']} is not the file that its package brought."

    # --- Old software ----------------------------------------------------------------------------------------------

    def read_weak_spots(self):
        """This says nothing about malware on the PC, only about an open door."""
        waiting = {}
        for line in self.run('apt', 'list', '--upgradable').splitlines():
            found = re.match(r'^([^/]+)/\S+ (\S+) .*upgradable from: (\S+?)\]', line)
            if found:
                waiting[found.group(1)] = found.group(3)
        for spot in WEAK_SPOTS['linuxPackages']:
            name = next((name for name in waiting if re.search(spot['name'], name)), None)
            if name:
                self.weak_spots.append(dict(name=f"{spot['product']} {waiting[name]}", text=spot['says'], cve=spot['cve'], exploited=spot['exploited']))

        status = self.text('/var/lib/dpkg/status', 100_000_000) or ''
        for name in 'xz-utils', 'liblzma5':
            found = re.search(rf'^Package: {name}\n(?:.+\n)*?Version: (\S+)', status, re.M)
            # After the back door was found, Debian and Ubuntu went back to an old version, and called it 5.6.1+really5.4.5.
            if found and re.search(WEAK_SPOTS['xz']['bad'], found.group(1).split('+really')[-1]):
                self.weak_spots.append(dict(name=f'{name} {found.group(1)}', text=WEAK_SPOTS['xz']['says'], cve=WEAK_SPOTS['xz']['cve'], exploited=False))

        stamps = [os.path.getmtime(self.root + path) for path in self.find('/var/lib/apt/lists/*Release')]
        if stamps:
            days = (self.time - datetime.datetime.fromtimestamp(max(stamps))).days
            if days > WEAK_SPOTS['oldAfterDays']:
                self.weak_spots.append(dict(name='Updates', text=f'The list of updates is {days} days old, so I can\'t tell what is missing. Run "sudo apt update".', cve='', exploited=False))
