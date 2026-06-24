import os
import re
from urllib.parse import urlparse

SRC_DIR = 'source'
TARGET = 'malicious-domains-blocklist.txt'


def normalize(domain):
    d = domain.strip()
    if not d:
        return ''
    if d.startswith('#') or d.startswith('!'):
        return ''
    # remove scheme if present
    if '://' in d:
        try:
            p = urlparse(d)
            d = p.netloc or p.path
        except Exception:
            pass
    # remove path/port
    d = d.split('/')[0]
    d = d.split(':')[0]
    d = d.lstrip(' .')
    d = d.rstrip(' .')
    # remove leading www.
    if d.startswith('www.'):
        d = d[4:]
    return d.lower()


def read_source():
    domains = set()
    if not os.path.isdir(SRC_DIR):
        return domains

    for root, _, files in os.walk(SRC_DIR):
        for name in sorted(files):
            if name.startswith('.'):
                continue
            path = os.path.join(root, name)
            try:
                with open(path, 'r', encoding='utf-8') as f:
                    for line in f:
                        normalized = normalize(line)
                        if normalized:
                            domains.add(normalized)
            except (FileNotFoundError, PermissionError, UnicodeDecodeError):
                continue

    return domains


def read_target():
    header = []
    existing = set()
    try:
        with open(TARGET, 'r', encoding='utf-8') as f:
            for line in f:
                l = line.rstrip('\n')
                if l.startswith('!'):
                    header.append(l)
                else:
                    m = re.match(r"\|\|([^\^/\s]+)\^", l)
                    if m:
                        existing.add(m.group(1).lower())
        return header, existing
    except FileNotFoundError:
        header = [
            '! Title: Malicious Domains Blocklist',
            '! Description: Blocks known malicious, phishing, scam, malware, and suspicious domains.',
            '! Version: 1.0.0',
            '! Homepage: https://github.com/SCUN-IT/malicious-domains-blocklist',
            '! Last modified: 2026-06-24T00:00:00Z',
            '!',
            '! Maintained by SCUN-IT'
        ]
        return header, set()


def write_target(header, domains):
    with open(TARGET, 'w', encoding='utf-8') as f:
        for h in header:
            f.write(h + '\n')
        f.write('\n')
        for d in sorted(domains):
            f.write(f'||{d}^\n')


if __name__ == '__main__':
    src = read_source()
    header, existing = read_target()
    combined = existing.union(src)
    if combined == existing:
        print('No changes to blocklist.')
    else:
        write_target(header, combined)
        print(f'Updated {TARGET}: {len(combined)} entries')
