"""Install guard: snapshot / verify / restore for an L4D2 installation and the Steam Cloud folder of app 550.

  snapshot <name> <install_dir>   write backup/guard_<name>/manifest.json + files.tar
  verify   <name> <install_dir>   compare the install (and userdata/550) with the snapshot; exit 1 on any difference
  restore  <name> <install_dir>   put back every file stored in files.tar that differs or is missing (asks y/N first)
  verify   <name> <install_dir> --fast   as verify, but a file whose size AND mtime equal the snapshot's is taken as
                                  unchanged without re-hashing (.exe/.dll are always re-hashed). shortcut: misses a
                                  change that keeps both size and mtime (deliberate tampering); use plain verify for that.

Manifest: every file's relative path, size and mtime; SHA-256 of every .exe/.dll and of every file under 1 MB.
files.tar: files under 1 MB of the types the game writes (see writable(): cfg/, *.cfg, *.vdf, *.txt, *.dt, ...)
plus the whole Steam userdata/<id>/550 folder. Every other file is protected by its hash (or size+mtime for large
assets); `restore` can only put back archived files and lists the rest. Read-only except `restore`.
"""
import hashlib, io, json, os, sys, tarfile, winreg

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')
SMALL = 1 << 20


def steam_userdata_550():
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r'Software\Valve\Steam') as k:
            steam = winreg.QueryValueEx(k, 'SteamPath')[0]
    except OSError:
        return []
    base = os.path.join(steam, 'userdata')
    return [os.path.join(base, d, '550') for d in os.listdir(base) if os.path.isdir(os.path.join(base, d, '550'))] \
        if os.path.isdir(base) else []


def sha(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()


def scan(root, tag, old=None):
    out = {}
    for d, _, fs in os.walk(root):
        for f in fs:
            p = os.path.join(d, f); st = os.stat(p)
            rel = tag + '/' + os.path.relpath(p, root).replace('\\', '/')
            e = dict(size=st.st_size, mtime=st.st_mtime_ns)
            binary = f.lower().endswith(('.exe', '.dll'))
            if st.st_size < SMALL or binary:
                o = (old or {}).get(rel)
                if o and not binary and 'sha256' in o and o['size'] == e['size'] and o['mtime'] == e['mtime']:
                    e['sha256'] = o['sha256']          # --fast: size and mtime unchanged -> reuse the snapshot hash
                else:
                    e['sha256'] = sha(p)
            out[rel] = (e, p)
    return out


def collect(install, old=None):
    files = scan(install, 'install', old)
    for u in steam_userdata_550():
        files.update(scan(u, 'userdata550:' + os.path.basename(os.path.dirname(u)), old))
    return files


WRITABLE_EXT = ('.cfg', '.vdf', '.txt', '.dt', '.tmp', '.log', '.dat', '.res', '.ini', '.json', '.dmp', '.mdmp', '.vcs')


def writable(rel):
    """Files the game may write (config/state/logs). Only these are archived, so the tar holds no game assets
    beyond small text config; everything else is protected by its hash in the manifest."""
    r = rel.lower()
    return r.endswith(WRITABLE_EXT) or '/cfg/' in r or '/save/' in r or '/downloads/' in r


def gdir(name):
    return os.path.join(ROOT, 'backup', f'guard_{name}')


def snapshot(name, install):
    d = gdir(name)
    if os.path.exists(d):
        sys.exit(f'{d} exists; choose another name')
    os.makedirs(d)
    files = collect(install)
    with tarfile.open(os.path.join(d, 'files.tar'), 'w') as t:
        for rel, (e, p) in files.items():
            if rel.startswith('userdata550:') or (e['size'] < SMALL and writable(rel)):
                t.add(p, arcname=rel)
    json.dump(dict(install=install, userdata=steam_userdata_550(), files={k: v[0] for k, v in files.items()}),
              open(os.path.join(d, 'manifest.json'), 'w'), indent=0)
    print(f'snapshot {name}: {len(files)} files, tar {os.path.getsize(os.path.join(d, "files.tar")) // 1024} KiB')


def diff(name, install, fast=False):
    m = json.load(open(os.path.join(gdir(name), 'manifest.json')))
    old = m['files']; now = collect(install, old if fast else None)
    added = sorted(set(now) - set(old)); removed = sorted(set(old) - set(now)); changed = []
    for k in set(now) & set(old):
        a, b = old[k], now[k][0]
        if a['size'] != b['size'] or a.get('sha256') != b.get('sha256') or ('sha256' not in a and a['mtime'] != b['mtime']):
            changed.append(k)
    return added, removed, sorted(changed), now


def verify(name, install, fast=False):
    added, removed, changed, _ = diff(name, install, fast)
    for tag, L in (('ADDED', added), ('REMOVED', removed), ('CHANGED', changed)):
        for k in L:
            print(tag, k)
    print(f'verify {name}: added {len(added)} removed {len(removed)} changed {len(changed)}' + (' (fast)' if fast else ''))
    return not (added or removed or changed)


def restore(name, install):
    added, removed, changed, now = diff(name, install)
    m = json.load(open(os.path.join(gdir(name), 'manifest.json')))
    targets = set(removed) | set(changed)
    with tarfile.open(os.path.join(gdir(name), 'files.tar')) as t:
        members = {x.name: x for x in t.getmembers()}
        todo = sorted(k for k in targets if k in members)
        unrestorable = sorted(k for k in targets if k not in members)
        print('will restore:', *todo, sep='\n  ')
        print('cannot restore (not in tar, large files):', *unrestorable, sep='\n  ')
        print('added since snapshot (left in place, listed only):', *added, sep='\n  ')
        if input('restore these files? [y/N] ').strip().lower() != 'y':
            print('nothing changed'); return
        for k in todo:
            tag, rel = k.split('/', 1)
            base = install if tag == 'install' else next(u for u in m['userdata'] if os.path.basename(os.path.dirname(u)) == tag.split(':', 1)[1])
            dst = os.path.join(base, rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            with t.extractfile(members[k]) as src, open(dst, 'wb') as out:
                out.write(src.read())
            print('restored', k)


if __name__ == '__main__':
    cmd, name, install = sys.argv[1:4]
    if cmd == 'snapshot':
        snapshot(name, install)
    elif cmd == 'verify':
        sys.exit(0 if verify(name, install, '--fast' in sys.argv[4:]) else 1)
    elif cmd == 'restore':
        restore(name, install)
