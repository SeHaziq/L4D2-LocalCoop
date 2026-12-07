"""P1.1 launcher: run the TESTBED copy of L4D2 offline (-insecure), either unpatched (baseline) or with the P1.1
patching runtime build/l4d2_4p.dll, drive a scripted 1-player -> 2-player session over netcon, monitor it, and report.

Modes
  baseline  no DLL. Same session. Records every exception (the benign list for p11) and the session behaviour.
  p11       inject build/l4d2_4p.dll (refused if it is a selftest build). Stage P1.1 = cap 2: no third player.

Sequence (docs/phase2k-p11-test-procedure.md)
  0. install_guard verify of the original install (+ Steam Cloud 550); abort if it differs. Testbed binaries are
     hash-checked against research/build_fingerprint.txt. Abort if left4dead2.exe is already running.
  1. start testbed left4dead2.exe as a debuggee with -insecure and a random netcon password; p11: inject the DLL after
     the WOW64 loader breakpoint (CreateRemoteThread(LoadLibraryW); the path string is the launcher's only write)
  2. hardware-breakpoint stop at the engine/server/client entry points (before each DllMain):
       baseline: image == file + relocations (tools/check_p11_selftest.check, expect_unpatched)
       p11:      status says active, stage 11, selftest_build 0, module verified via the load notification and (client,
                 server) patched; then the full independent byte check of that module from the live process
                 (every write window, every trampoline == its own JSON code + fixups, M1/M2 refs, store contents)
  3. the debugger STAYS attached for the session: every exception is recorded with module+RVA. p11: a fatal exception
     (access violation, heap corruption, stack overrun, illegal instruction, stack overflow) in a game module that is not
     in the baseline benign list stops the test (TerminateProcess)
  4. scripted session over netcon: map c1m1_hotel (1 player) -> hold -> connect_splitscreen localhost 2 -> hold ->
     changelevel c1m2_streets -> hold. You may play with two XInput pads during the holds (manual checklist in the doc)
  5. p11 monitor every 2 s: counters (only the 4 cap-2-expected ones may be non-zero), tripwire fields, integrity of
     every patched window and trampoline, and the OLD M1/M2 storage (must never change: a change = a missed writer).
     Any violation stops the test
  6. TerminateProcess at the end (no clean quit, so no config write); install_guard verify again; JSON report + verdict
Usage: python p11_launcher.py {baseline|p11} <out.json> [--hold-1p S] [--hold-2p S] [--benign baseline.json]"""
import argparse, ctypes, ctypes.wintypes as W, json, os, re, secrets, socket, struct, subprocess, sys, threading, time, traceback
import pefile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import dryrun_launcher as D
import p1_launcher as P
import check_p11_selftest as C
import netcon

ROOT, TESTBED, ORIGINAL = P.ROOT, P.TESTBED, P.ORIGINAL
D.GAME = TESTBED   # ModuleCheck (entry RVAs, clean images) must read the testbed files; the original install can be updated by Steam (2026-11-29)
DLL = os.path.join(ROOT, 'build', 'l4d2_4p.dll')
SPECS = {m: os.path.join(ROOT, 'research', 'phase2k', 'patch_spec_%s.txt' % m) for m in ('p11', 'p12', 'p4')}
SPEC = SPECS['p11']                                              # baseline: only for the unpatched byte checks
ORIG_SNAPSHOT = 'original_slim_2026-12-07b'   # re-taken 2026-12-07 (user played the real game since; only config, cache and workshop files differed). Before 12-02: re-taken 2026-12-02 after the user ran the real game via Steam at 17:25 (config.cfg changed, addonlist.txt removed; user approved new baseline). Before: original_slim_2026-12-01
k32 = P.k32
k32.TerminateProcess.argtypes = [W.HANDLE, W.UINT]
# status v4 offsets (static_assert in src/l4d2_4p/l4d2_4p.cpp); v3 tripwire fields, v4 cap / max history / heap checks
OFF = dict(active=8, refused=12, mod=24, stage=216, selftest=220, side=224, patched=228, writes=232, tramps=236, stores=240,
           trap_code=244, trap_eip=248, trap_addr=252, trap_regs=256, ctr_n=288, ctr_expect=292, ctr=388, sha=772, slot_hooked=840, slot_calls=844,
           slot_neg=848, slot_trap_slot=852, slot_trap_max=856, slot_trap_caller=860, cap=864, slot_first_ms=868,
           slot_max_last=872, slot_max_changes=876, slot_max_change_ms=880, slot_max_change_val=896, heap_checks=912,
           heap_bad=916, side_rw_pages=924, m6_players=928, m6_witch=932, m6_bad_size=936,
           sv_calls=940, sv_found2=944, sv_added2=948, v345_calls=952, v345_found2=956, v345_added2=960, slot_pairs=964, size=968)
FATAL = {0xC0000005: 'access violation', 0xC0000374: 'heap corruption', 0xC0000409: 'stack buffer overrun',
         0xC000001D: 'illegal instruction', 0xC00000FD: 'stack overflow', 0xC0000096: 'privileged instruction'}
IGNORED = {0x406D1388, 0xE06D7363, 0x40010006, 0x4001000A}    # thread name, C++ throw, OutputDebugString A/W
GAME_MODS = {'engine.dll', 'server.dll', 'client.dll', 'l4d2_4p.dll', 'left4dead2.exe', 'materialsystem.dll',
             'shaderapidx9.dll', 'vstdlib.dll', 'tier0.dll', 'filesystem_stdio.dll', 'inputsystem.dll', 'vgui2.dll',
             'vguimatsurface.dll', 'datacache.dll', 'studiorender.dll', 'soundemittersystem.dll', 'scenefilecache.dll',
             'launcher.dll', 'matchmaking.dll', 'gameui.dll', 'serverbrowser.dll', 'vphysics.dll', 'vscript.dll'}


def u32(b, o):
    return struct.unpack_from('<I', b, o)[0]


class Session:
    def __init__(self, mode, args):
        self.mode, self.args = mode, args
        self.patched = mode in ('p11', 'p12', 'p4')
        self.cap = {'p12': 3, 'p4': 4}.get(mode, 2)
        self.stage_name = {'p12': 'P1.2', 'p4': 'FINAL'}.get(mode, 'P1.1')
        self.spec = SPECS.get(mode, SPEC)
        self.rep = dict(started=time.strftime('%Y-%m-%d %H:%M:%S'), mode=mode, exe=TESTBED,
                        offline='testbed exe started directly with -insecure; local listen server only (map / connect_splitscreen localhost)')
        self.errors = self.rep['errors'] = []
        self.events = self.rep['events'] = []
        self.exceptions = self.rep['exceptions'] = []
        self.stop_reason = None; self.lock = threading.Lock()
        self.mods = {}                      # name -> (base, size, path)
        self.W, self.T, self.S = C.load_spec(self.spec)
        self.js = C.load_json()
        self.M = dict(base={}, sym={}, T={}, S={})
        self.integrity = []                 # (label, addr, bytes) that must never change
        self.old_storage = []               # (label, addr, bytes) old M1/M2 blocks
        self.benign = set()
        if args.benign:
            self.benign = {(e['code'], e['module'], e['rva']) for e in json.load(open(args.benign))['exceptions'] if e.get('module')}

    def ev(self, msg):
        t = round(time.time() - self.t0, 1)
        with self.lock:
            self.events.append([t, msg])
        print('[%6.1f] %s' % (t, msg), flush=True)

    def stop(self, why):
        with self.lock:
            if self.stop_reason:
                return
            self.stop_reason = why
        self.ev('STOP: ' + why)
        k32.TerminateProcess(W.HANDLE(self.hp), 0x4C344B21)

    # ---------------------------------------------------------------- status block (p11)
    def status(self):
        return D.read_mem(self.hp, self.dll_base + self.status_rva, OFF['size'])

    def module_of(self, addr):
        for n, (b, s, _) in self.mods.items():
            if b <= addr < b + s:
                return n, addr - b
        return None, None

    # ---------------------------------------------------------------- entry stop checks
    def entry_check(self, name, base):
        size = self.mods[name][1]
        img = D.read_mem(self.hp, base, size)
        self.M['base'][name] = base
        r = dict(base=hex(base))
        if self.mode == 'baseline':
            probs = C.check([w for w in self.W if w['mod'] == name], {}, {}, self.M, {name: (base, img)}, self.js, True, log=lambda s: None)
            r.update(unpatched_check=not probs, problems=probs[:20])
            return r, not probs
        st = self.status()
        mo = OFF['mod'] + 64 * D.SLOT[name]
        ds = dict(active=u32(st, 8), refused=u32(st, 12), stage=u32(st, OFF['stage']), selftest_build=u32(st, OFF['selftest']),
                  seen=u32(st, mo + 16), via=u32(st, mo + 28), ident=u32(st, mo + 32), text=u32(st, mo + 36),
                  imm_bad=u32(st, mo + 44), ref_bad=u32(st, mo + 52), end_bad=u32(st, mo + 60),
                  patched_mask=u32(st, OFF['patched']), side_arena=hex(u32(st, OFF['side'])), spec_sha=st[OFF['sha']:OFF['sha'] + 64].decode())
        r['dll_status'] = ds
        want_patch = name in ('client.dll', 'server.dll', 'engine.dll')   # engine: the active-slot tripwire
        ok = (ds['active'] == 1 and ds['stage'] == {'p12': 12, 'p4': 14}.get(self.mode, 11) and ds['selftest_build'] == 0 and ds['seen'] and ds['via'] == 1 and
              ds['ident'] and ds['text'] and not (ds['imm_bad'] or ds['ref_bad'] or ds['end_bad']) and
              (not want_patch or ds['patched_mask'] >> D.SLOT[name] & 1) and
              (name != 'engine.dll' or u32(st, OFF['slot_hooked']) == 1))
        r['status_ok'] = bool(ok)
        if not want_patch:
            probs = C.check([w for w in self.W if w['mod'] == name], {}, {}, self.M, {name: (base, img)}, self.js, True, log=lambda s: None)
        else:
            self.M['sym'].update(SA=u32(st, OFF['side']), CT=self.dll_base + self.status_rva + OFF['ctr'],
                                 H_SV=self.dll_base + self.h_rva['helper_sv_setupvis'], H_V345=self.dll_base + self.h_rva['helper_vf345'],
                                 H_SLOT=self.dll_base + self.h_rva['@helper_set_active_slot@12'],
                                 H_M6=self.dll_base + self.h_rva['helper_m6_alloc'],
                                 H_LAYOUT3=self.dll_base + self.h_rva['helper_layout3'],
                                 H_PAD=self.dll_base + self.h_rva['helper_pad_slot'],
                                 H_HUDCOND=self.dll_base + self.h_rva['helper_hudcond'])
            self.place(name, base, img)
            probs = C.check([w for w in self.W if w['mod'] == name], {i: t for i, t in self.T.items() if t['mod'] == name},
                            self.S, self.M, {name: (base, img)}, self.js, False, log=lambda s: None, stage=self.stage_name)
            self.snapshot(name, base)
        r.update(byte_check=not probs, problems=probs[:20])
        return r, bool(ok) and not probs

    def restore_cloud(self, out_o, out):
        """The testbed shares the account's Steam Cloud folder (userdata/<id>/550) with the real install, and the game
        rewrites remote/cfg/config.cfg itself. If the ONLY differences from the original snapshot are CHANGED files
        under userdata550, copy them to backup/steamcloud_after_<report>_<time>/ and restore them from the snapshot
        (user approved 2026-11-28). Anything else (an install file, an added or removed file) is left alone and fails."""
        diffs = [l for l in out_o if l.split(' ', 1)[0] in ('CHANGED', 'ADDED', 'REMOVED')]
        r = self.rep['cloud_restore'] = dict(diffs=diffs)
        summ = next((re.search(r'added (\d+) removed (\d+) changed (\d+)', l) for l in reversed(out_o) if 'added' in l), None)
        counts = tuple(int(x) for x in summ.groups()) if summ else None
        if not diffs or counts != (0, 0, len(diffs)) or not all(l.startswith('CHANGED userdata550:') for l in diffs):
            r['done'] = False; r['why'] = 'differences outside the Steam Cloud folder, or none listed: not restored'
            return False
        man = json.load(open(os.path.join(ROOT, 'backup', 'guard_' + ORIG_SNAPSHOT, 'manifest.json')))
        bdir = os.path.join(ROOT, 'backup', 'steamcloud_after_%s_%s' % (os.path.splitext(os.path.basename(out))[0], time.strftime('%Y%m%d_%H%M%S')))
        for l in diffs:
            tag, rel = l.split(' ', 1)[1].split('/', 1)
            src = os.path.join(next(u for u in man['userdata'] if os.path.basename(os.path.dirname(u)) == tag.split(':', 1)[1]), rel)
            dst = os.path.join(bdir, tag.replace(':', '_'), rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            with open(src, 'rb') as fi, open(dst, 'wb') as fo:
                fo.write(fi.read())
        p = subprocess.run([sys.executable, os.path.join(ROOT, 'tools', 'install_guard.py'), 'restore', ORIG_SNAPSHOT, ORIGINAL],
                           input='y\n', capture_output=True, text=True)
        ok, after = P.guard(ORIG_SNAPSHOT, ORIGINAL)
        r.update(done=True, backup=os.path.relpath(bdir, ROOT), restore_out=p.stdout.strip().splitlines()[-6:], verify_after=after[-2:], clean=ok)
        print('Steam Cloud files restored from %s (copies of the changed files in %s): %s' % (ORIG_SNAPSHOT, r['backup'], 'verify clean' if ok else 'VERIFY STILL DIFFERS'))
        return ok

    def stack_of(self, ht):
        """eip/esp/ebp and the 16 dwords at esp of a WOW64 thread, each resolved to module+rva when it falls in one."""
        try:
            if not ht:
                return 'no thread handle'
            c = (ctypes.c_ubyte * 0x2cc)(); ctypes.memmove(c, (0x00010003).to_bytes(4, 'little'), 4)   # CONTROL | INTEGER
            if not k32.Wow64GetThreadContext(W.HANDLE(ht), c):
                return 'Wow64GetThreadContext failed %d' % ctypes.get_last_error()
            b = bytes(c); eip, ebp, esp = (struct.unpack_from('<I', b, o)[0] for o in (0xb8, 0xb4, 0xc4))
            words = struct.unpack('<16I', D.read_mem(self.hp, esp, 64))
            res = lambda v: (lambda m: '%s+%x' % m if m[0] else hex(v))(self.module_of(v))
            regs = {n: struct.unpack_from('<I', b, o)[0] for n, o in (('eax', 0xb0), ('ecx', 0xac), ('edx', 0xa8), ('ebx', 0xa4),
                                                                      ('esi', 0xa0), ('edi', 0x9c))}
            def text(v):                                                  # a short ASCII string at v, if there is one
                try:
                    t = D.read_mem(self.hp, v, 48).split(bytes(1))[0]
                    return t.decode() if len(t) >= 3 and all(32 <= c < 127 for c in t) else None
                except OSError:
                    return None
            frame = []                                                    # ebp chain: up to 8 return addresses
            fp = ebp
            for _ in range(8):
                try:
                    nfp, ret = struct.unpack('<2I', D.read_mem(self.hp, fp, 8))
                except OSError:
                    break
                frame.append(res(ret))
                if nfp <= fp:
                    break
                fp = nfp
            strings = {k: t for k, v in list(regs.items()) + [('ebp+%x' % o, w) for o, w in zip(range(8, 24, 4),
                       struct.unpack('<4I', D.read_mem(self.hp, ebp + 8, 16)))] if (t := text(v))}
            # CCvar hash walk (run 14): esi = entry {key, ConCommandBase *p}; dump around p and say where p lives
            entry = None
            try:
                key, p = struct.unpack('<2I', D.read_mem(self.hp, regs['esi'], 8))
                entry = dict(key=hex(key), p=hex(p), p_in=res(p), around_p=D.read_mem(self.hp, p - 0x20, 0x80).hex())
            except OSError as ex:
                entry = 'esi not readable: %s' % ex
            return dict(eip=hex(eip), ebp=hex(ebp), esp=hex(esp), regs={k: hex(v) for k, v in regs.items()}, strings=strings,
                        frames=frame, at_esp=[res(v) for v in words], esi_entry=entry)
        except Exception as ex:
            return 'stack read failed: %s' % ex

    def place(self, name, base, img):
        """Placements from the live image: trampoline n = target of the site jmp that names T<n>; store n = the value
        of a site that names S<n> minus its addend. The check then verifies everything against these."""
        for w in (x for x in self.W if x['mod'] == name):
            for f in w['fix']:
                _, at, kind, div, addend, terms = f.split(':')
                at = int(at, 16); v = u32(img, w['rva'] + at)
                for t in terms.split(','):
                    sym = t.split('*')[0]
                    if sym[0] == 'T' and kind == 'r' and terms == sym + '*1':
                        n = int(sym[1:]); a = (base + w['rva'] + at + 4 + v) & 0xffffffff
                        self.M['T'].setdefault(n, (a, D.read_mem(self.hp, a, len(self.T[n]['code']))))
                    elif sym[0] == 'S' and terms == sym + '*1':
                        n = int(sym[1:]); a = (v - int(addend)) & 0xffffffff
                        self.M['S'].setdefault(n, (a, D.read_mem(self.hp, a, self.S[n]['size'])))
        for n, t in self.T.items():
            if t['mod'] == name and n not in self.M['T']:
                self.errors.append('trampoline %d not found from its site' % n)
                self.M['T'][n] = (0, b'')
        # P1.2: some stores are referenced only from trampolines (INIT copies); read them from the placed trampoline
        for n, t in self.T.items():
            addr, code = self.M['T'].get(n, (0, b''))
            if t['mod'] != name or not addr:
                continue
            for f in t['fix']:
                _, at, kind, div, addend, terms = f.split(':')
                sym = terms.split('*')[0]
                if kind == 'a' and sym[0] == 'S' and sym[1:].isdigit() and terms == sym + '*1' and int(sym[1:]) not in self.M['S']:
                    k = int(sym[1:]); a = (u32(code, int(at, 16)) - int(addend)) & 0xffffffff
                    self.M['S'][k] = (a, D.read_mem(self.hp, a, self.S[k]['size']))
        for n, s in self.S.items():
            if s['mod'] == name and n not in self.M['S']:
                self.errors.append('store %d not found from any site or trampoline' % n)

    def snapshot(self, name, base):
        for w in (x for x in self.W if x['mod'] == name):
            a = base + w['rva']; self.integrity.append(('%s+%x' % (name, w['rva']), a, D.read_mem(self.hp, a, len(w['rep']))))
        for n, t in self.T.items():
            if t['mod'] == name and self.M['T'][n][0]:
                self.integrity.append(('T%d' % n, self.M['T'][n][0], self.M['T'][n][1]))
        for n, s in self.S.items():
            if s['mod'] == name:
                a = base + s['lo']; self.old_storage.append(('old S%d %s+%x' % (n, name, s['lo']), a, D.read_mem(self.hp, a, s['copy'])))

    # ---------------------------------------------------------------- monitor (p11)
    def monitor(self):
        last = {}
        while self.alive():
            try:
                st = self.status()
                tc = u32(st, OFF['trap_code'])
                if tc:
                    regs = [hex(u32(st, OFF['trap_regs'] + 4 * i)) for i in range(8)]
                    self.rep['tripwire'] = dict(code=hex(tc), eip=hex(u32(st, OFF['trap_eip'])), addr=hex(u32(st, OFF['trap_addr'])), regs=regs,
                                                slot=u32(st, OFF['slot_trap_slot']), slot_max=u32(st, OFF['slot_trap_max']),
                                                slot_caller=hex(u32(st, OFF['slot_trap_caller'])))
                    self.stop('runtime tripwire %s' % hex(tc))
                self.rep['set_active_slot'] = dict(calls=u32(st, OFF['slot_calls']), negative=u32(st, OFF['slot_neg']),
                                                   first_ms=u32(st, OFF['slot_first_ms']), max_changes=[
                                                       (u32(st, OFF['slot_max_change_ms'] + 4 * k), u32(st, OFF['slot_max_change_val'] + 4 * k))
                                                       for k in range(min(4, u32(st, OFF['slot_max_changes'])))])
                self.rep['heap'] = dict(checks=u32(st, OFF['heap_checks']), bad=u32(st, OFF['heap_bad']))
                self.rep['m6_alloc'] = dict(players=u32(st, OFF['m6_players']), witch=u32(st, OFF['m6_witch']))
                self.rep['m8'] = {k: u32(st, OFF[k]) for k in ('sv_calls', 'sv_found2', 'sv_added2', 'v345_calls', 'v345_found2', 'v345_added2')}
                self.rep['slot_pairs'] = u32(st, OFF['slot_pairs'])
                n = u32(st, OFF['ctr_n'])
                ctr = [u32(st, OFF['ctr'] + 4 * i) for i in range(n)]
                exp = st[OFF['ctr_expect']:OFF['ctr_expect'] + n]
                self.rep['counters'] = {i: c for i, c in enumerate(ctr) if c}
                for i, c in enumerate(ctr):
                    if c and c != last.get(i):
                        self.ev('counter %d = %d (%s)' % (i, c, 'cap-2 expected' if exp[i] else 'NOT ALLOWED at cap 2'))
                        last[i] = c
                    if c and not exp[i]:
                        self.stop('counter %d non-zero at cap 2' % i)
                for label, a, b in self.integrity:
                    if D.read_mem(self.hp, a, len(b)) != b:
                        self.stop('integrity: %s changed' % label)
                for label, a, b in self.old_storage:
                    if D.read_mem(self.hp, a, len(b)) != b:
                        self.stop('old storage written (missed reference?): %s' % label)
            except OSError as ex:
                if self.alive():
                    self.errors.append('monitor: %s' % ex)
            time.sleep(2)

    def alive(self):
        return k32.WaitForSingleObject(W.HANDLE(self.hp), 0) == 0x102

    # ---------------------------------------------------------------- scripted session
    def nc(self, cmd, wait=2.0):
        return netcon.send(D.NETCON_PORT, self.pw, cmd, wait)

    def humans(self, status):
        # the server's own count: a split-screen user's uniqueid column reads "BOT" (baseline 2026-11-26), so rows can't
        # be classified by that column; the last `players : N humans` line in the reply is the current one
        m = re.findall(r'players\s*:\s*(\d+) humans', status)
        return (int(m[-1]) if m else 0), [l for l in status.splitlines() if l.lstrip().startswith('#') and '"' in l]

    def wait_for(self, what, pred, timeout):
        end = time.time() + timeout
        while time.time() < end and self.alive() and not self.stop_reason:
            try:
                s = self.nc('status', 1.5)
                if pred(s):
                    return s
            except OSError:
                pass
            time.sleep(3)
        raise TimeoutError(what)

    def hold(self, seconds):
        end = time.time() + seconds
        while time.time() < end and self.alive() and not self.stop_reason:
            time.sleep(1)

    def positions(self, label):
        """Exploratory (unverified): per-slot getpos over netcon. Recorded raw; the input/view matrix is judged from these
        replies plus the user's own observation."""
        rows = self.rep.setdefault('positions', [])
        for cmd in ('getpos', 'cmd2 getpos', 'cmd3 getpos', 'cmd4 getpos')[:self.cap]:
            try:
                rows.append(dict(label=label, t=round(time.time() - self.t0, 1), cmd=cmd, reply=self.nc(cmd, 1).splitlines()[-4:]))
            except OSError as ex:
                rows.append(dict(label=label, cmd=cmd, error=str(ex)))

    def scenario(self):
        steps = self.rep['scenario'] = {}
        try:
            cands = [os.environ.get('NETCON_HOST'), '127.0.0.1', '172.19.192.1'] + socket.gethostbyname_ex(socket.gethostname())[2]
            end = time.time() + 150
            while time.time() < end and self.alive() and 'host' not in steps:
                for h in [c for c in cands if c]:
                    try:
                        netcon.HOST = h; self.nc('echo l4d2_4p', 0.5); steps['host'] = h; break
                    except OSError:
                        continue
                time.sleep(3)
            if 'host' not in steps:
                raise TimeoutError('netcon not reachable')
            self.ev('netcon on %s' % steps['host'])
            time.sleep(10)                                           # let the main menu settle
            # With Steam offline the listen server drops every client after ~90 s ("STEAMAUTH ... failure code 1",
            # "No Steam logon", baseline 2026-11-26). sv_lan 1 = LAN server, no Steam ticket validation (H: avoids it).
            steps['sv_lan'] = self.nc('sv_lan 1', 1).splitlines()[-5:]
            if self.args.menu_only:                                  # manual check at the main menu: no map, no players
                self.ev('menu only: staying at the main menu for up to %d s (close the game to end)' % self.args.menu_only)
                self.hold(self.args.menu_only)
                steps['menu_only'] = True
                return
            # native 2-player split choice: 0 = automatic (vertical on widescreen), 1 = horizontal, 2 = vertical
            steps['ss_splitmode'] = self.nc('ss_splitmode %d' % self.args.splitmode, 1).splitlines()[-3:]
            # gyro / touchpad aiming off for every player (user request 2026-12-02): sc_mouse_sensitivity scales the Steam
            # Input API's mouse-like camera inputs only; stick aiming (sc_pitch/yaw_sensitivity) is unchanged
            steps['gyro_off'] = self.nc('sc_mouse_sensitivity 0; sc_mouse_sensitivity2 0; sc_mouse_sensitivity3 0; sc_mouse_sensitivity4 0', 1).splitlines()[-3:]
            self.nc('map c1m1_hotel', 1)
            s = self.wait_for('map c1m1_hotel', lambda s: 'c1m1_hotel' in s and self.humans(s)[0] >= 1, 240)
            steps['1p'] = dict(humans=self.humans(s)[0], status=s.splitlines()[-20:]); self.ev('1 player on c1m1_hotel')
            self.hold(self.args.hold_1p)
            # Phase 2 used `connect_splitscreen localhost 2` (game started through Steam). This run's listen server
            # reports its own udp/ip; try localhost first, then loopback and that address, keeping every reply.
            m = re.search(r'udp/ip\s*:\s*([0-9.]+):(\d+)', s)
            targets = ['localhost', '127.0.0.1:%s' % (m.group(2) if m else '27015')] + (['%s:%s' % m.groups()] if m else [])
            steps['connect_tries'] = []
            first = self.args.players or (self.cap if self.args.direct_3p else 2)   # --players N / --direct-3p: one reconnect
            for tgt in targets:
                reply = self.nc('connect_splitscreen %s %d' % (tgt, first), 8)
                steps['connect_tries'].append(dict(target=tgt, reply=reply.splitlines()[-30:]))
                try:
                    s = self.wait_for('%d local players' % first, lambda s: self.humans(s)[0] >= first, 180)
                    steps['connect_target'] = tgt; break
                except TimeoutError:
                    steps['connect_tries'][-1]['status'] = self.nc('status', 1.5).splitlines()[-12:]
            else:
                raise TimeoutError('%d local players (all connect_splitscreen targets)' % first)
            steps['2p'] = dict(humans=self.humans(s)[0], status=s.splitlines()[-20:]); self.ev('%d local players' % first)
            n = self.args.players or self.cap                            # --players N: stay at N players
            if first == n and n >= 3:                                # --direct-3p / --players N: no 2-player regression phase
                steps['%dp' % n] = steps['2p']; steps['direct'] = True
            elif n >= 3:                                             # P1.2 / P4: short 2-player regression phase, then n
                self.hold(self.args.hold_2p / 4)
                steps['%dp_reply' % n] = self.nc('connect_splitscreen %s %d' % (steps['connect_target'], n), 8).splitlines()[-30:]
                s = self.wait_for('%d local players' % n, lambda s: self.humans(s)[0] >= n, 180)
                steps['%dp' % n] = dict(humans=self.humans(s)[0], status=s.splitlines()[-20:]); self.ev('%d local players' % n)
            self.positions('before changelevel')
            self.hold(self.args.hold_2p / 2)
            self.positions('after hold')
            self.nc('changelevel c1m2_streets', 1)
            s = self.wait_for('changelevel c1m2_streets', lambda s: 'c1m2_streets' in s and self.humans(s)[0] >= n, 300)
            steps['changelevel'] = dict(humans=self.humans(s)[0], status=s.splitlines()[-20:]); self.ev('%d players on c1m2_streets' % n)
            self.hold(self.args.hold_2p / 2)
            self.positions('end')
            if self.alive() and not self.stop_reason:
                s = self.nc('status', 1.5); steps['final'] = dict(humans=self.humans(s)[0], status=s.splitlines()[-20:])
                steps['completed'] = True; self.ev('session complete')
        except Exception as ex:
            steps['failed'] = '%s: %s' % (type(ex).__name__, ex)
            self.ev('scenario failed: %s' % steps['failed'])
        finally:
            if self.alive():
                k32.TerminateProcess(W.HANDLE(self.hp), 0)           # no clean quit: no config write

    # ---------------------------------------------------------------- main
    def run(self, out):
        rep = self.rep
        log = os.path.join(ROOT, 'research', 'phase2k', 'p11_runtime.log')
        conlog = os.path.join(TESTBED, 'left4dead2', 'console.log')       # -condebug output (testbed only)
        if os.path.exists(conlog):
            os.remove(conlog)
        if os.path.exists(log):
            os.remove(log)
        ok_o, out_o = P.guard(ORIG_SNAPSHOT, ORIGINAL); ok_t, out_t = P.guard('testbed_2026-11-20', TESTBED)
        rep['guard_before'] = dict(original_clean=ok_o, original=out_o[-3:], testbed_clean=ok_t, testbed=out_t[-4:])
        assert ok_o, 'original install differs from snapshot - aborting'
        assert not D.l4d2_processes(), 'left4dead2.exe already running'
        for n in D.FILES:
            assert D.sha(os.path.join(TESTBED, D.FILES[n])) == D.fingerprint()[D.FP_NAMES[n]], n
        if self.patched:
            pe = pefile.PE(DLL, fast_load=True)
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT']])
            ex = {e.name.decode(): e.address for e in pe.DIRECTORY_ENTRY_EXPORT.symbols}
            assert 'l4d2_4p_manifest' not in ex and 'l4d2_4p_scan_loaded' not in ex, 'refusing a SELFTEST build of the runtime'
            self.status_rva = ex['g_l4d2_4p_status']; self.h_rva = ex
            rep['dll_sha256'] = D.sha(DLL); rep['spec_sha256'] = D.sha(self.spec)
        checks = {n: D.ModuleCheck(n) for n in D.FILES}
        for n in D.FILES:                                        # parse the clean images before the clock starts
            C.Clean.get(n)
        llw = P.export_rva(r'C:\Windows\SysWOW64\kernel32.dll', 'LoadLibraryW')
        self.pw = os.environ.get('L4D2_NETCON_PW') or secrets.token_hex(8)   # env: lets a second script drive the session
        argv = ['-insecure', '-novid', '-console', '-condebug', '-windowed', '-w', str(self.args.width), '-h', str(self.args.height), '-netconport', str(D.NETCON_PORT), '-netconpassword', self.pw]
        rep['launch_args'] = [a if a != self.pw else '<random>' for a in argv]
        os.environ['L4D2_4P_SPEC'] = self.spec; os.environ['L4D2_4P_LOG'] = log
        exe = os.path.join(TESTBED, 'left4dead2.exe')
        cmd = ctypes.create_unicode_buffer(subprocess.list2cmdline([exe] + argv))
        si = D.STARTUPINFO(); si.cb = 104; pi = D.PROCESS_INFORMATION()
        if not k32.CreateProcessW(exe, cmd, None, None, False, D.DEBUG_ONLY_THIS_PROCESS, None, TESTBED, ctypes.byref(si), ctypes.byref(pi)):
            raise OSError(ctypes.get_last_error(), 'CreateProcessW')
        k32.DebugSetProcessKillOnExit(False)
        self.hp = pi.hProcess; self.t0 = time.time(); self.dll_base = None
        threads = {pi.tid: pi.hThread}; armed, pending, entries = {}, {}, {}
        wow_bp = False; kbase = None; injected = self.mode == 'baseline'; exited = None
        started = False; evd = D.DEBUG_EVENT(); entry_ok = True; paused = 0.0   # time spent in our entry checks
        try:
            while True:
                if not started and time.time() - self.t0 - paused > D.TIMEOUT:
                    self.stop('entry stops not reached in %d s' % D.TIMEOUT)
                if not k32.WaitForDebugEvent(ctypes.byref(evd), 1000):
                    continue
                status = D.DBG_CONTINUE; u = evd.u
                if evd.Code == D.CREATE_PROCESS:
                    k32.CloseHandle(W.HANDLE(D.u64(u, 0)))
                elif evd.Code == D.CREATE_THREAD:
                    threads[evd.Tid] = D.u64(u, 0)
                    if armed:
                        D.apply_all({evd.Tid: threads[evd.Tid]}, armed, self.errors)
                elif evd.Code == D.EXIT_THREAD:
                    threads.pop(evd.Tid, None)
                elif evd.Code == D.LOAD_DLL:
                    hfile = D.u64(u, 0); base = D.u64(u, 8); path = D.path_of(hfile)
                    if hfile:
                        k32.CloseHandle(W.HANDLE(hfile))
                    low = path.lower(); name = os.path.basename(low)
                    try:
                        hdr = D.read_mem(self.hp, base, 0x400); size = u32(hdr, u32(hdr, 0x3c) + 0x50)
                    except OSError:
                        size = 0
                    self.mods.setdefault(name, (base, size, path))
                    if low.endswith(r'\syswow64\kernel32.dll'):
                        kbase = base
                    elif name == 'l4d2_4p.dll':
                        self.dll_base = base; self.ev('runtime DLL loaded at %#x' % base)
                    elif name in checks and low.endswith(D.FILES[name].lower()) and name not in entries:
                        entry = base + checks[name].entry_rva
                        armed[D.SLOT[name]] = entry; pending[entry] = (name, base)
                        if evd.Tid not in threads:
                            threads[evd.Tid] = k32.OpenThread(0x1FFFFF, False, evd.Tid)
                        D.apply_all(threads, armed, self.errors)
                        rep.setdefault('load_order', []).append([name, round(time.time() - self.t0, 2), self.dll_base is not None])
                elif evd.Code == D.EXC:
                    code = D.u32(u, 0); addr = D.u64(u, 16); first = D.u32(u, 152)
                    if code == 0x4000001F and not wow_bp:
                        wow_bp = True
                    elif code == 0x80000003 and not rep.get('native_bp'):
                        rep['native_bp'] = True
                    elif code in D.SINGLE_STEPS and addr in pending:
                        name, base = pending.pop(addr)
                        armed.pop(D.SLOT[name], None); D.apply_all(threads, armed, self.errors)
                        c0 = time.time()
                        try:
                            r, ok = self.entry_check(name, base)
                        except Exception:
                            r, ok = dict(error=traceback.format_exc()), False
                        paused += time.time() - c0
                        r['seconds'] = round(time.time() - self.t0, 2); r['check_s'] = round(time.time() - c0, 1)
                        entries[name] = r; entry_ok &= ok
                        self.ev('entry stop %s: %s' % (name, 'OK' if ok else 'FAILED'))
                        if not ok:
                            self.stop('entry check failed for %s' % name)
                        elif len(entries) == len(D.FILES) and not started:
                            started = True
                            if self.patched:
                                threading.Thread(target=self.monitor, daemon=True).start()
                            threading.Thread(target=self.scenario, daemon=True).start()
                    elif code in IGNORED:                            # not recorded; still passed to the game's own handlers
                        status = D.DBG_CONTINUE if code == 0x406D1388 else D.DBG_EXCEPTION_NOT_HANDLED
                    else:
                        mod, rva = self.module_of(addr)
                        e = dict(code=hex(code), first_chance=bool(first), addr=hex(addr), module=mod, rva=hex(rva) if rva is not None else None,
                                 t=round(time.time() - self.t0, 1))
                        if code == 0xC0000005:
                            e['access'] = hex(D.u64(u, 40))
                        if code in FATAL:                                    # every fatal fault: registers, stack, strings
                            e['stack'] = self.stack_of(threads.get(evd.Tid))
                        if len(self.exceptions) < 500:
                            self.exceptions.append(e)
                        key = (e['code'], e['module'], e['rva'])
                        fatal = code in FATAL and (mod in GAME_MODS or mod is None) and key not in self.benign
                        if self.patched and (fatal or not first):
                            self.stop('%s exception %s at %s+%s' % ('first-chance' if first else 'second-chance', FATAL.get(code, hex(code)), mod, e['rva']))
                        status = D.DBG_EXCEPTION_NOT_HANDLED
                elif evd.Code == D.EXIT_PROCESS:
                    exited = D.u32(u, 0)
                if not injected and wow_bp and kbase:
                    s = (DLL + '\0').encode('utf-16-le')
                    mem = k32.VirtualAllocEx(self.hp, None, len(s), 0x3000, 0x04)
                    n = ctypes.c_size_t()
                    k32.WriteProcessMemory(self.hp, mem, s, len(s), ctypes.byref(n))
                    th = k32.CreateRemoteThread(self.hp, None, 0, kbase + llw, mem, 0, None)
                    rep['inject'] = dict(ok=bool(th), at_s=round(time.time() - self.t0, 2), err=ctypes.get_last_error() if not th else 0)
                    injected = True
                k32.ContinueDebugEvent(evd.Pid, evd.Tid, status)
                if exited is not None:
                    break
        except Exception:
            self.errors.append(traceback.format_exc())
            if self.alive():
                k32.TerminateProcess(W.HANDLE(self.hp), 0)
        rep.update(entries=entries, exit_code=hex(exited) if exited is not None else None, stop_reason=self.stop_reason,
                   duration_s=round(time.time() - self.t0, 1))
        rep['console_log'] = open(conlog, encoding='utf-8', errors='replace').read().splitlines()[-200:] if os.path.exists(conlog) else None
        for src, suffix in ((conlog, '_console.log'), (log, '_runtime.log')):    # full copies for per-slot analysis
            if os.path.exists(src):
                with open(src, 'rb') as fi, open(os.path.splitext(out)[0] + suffix, 'wb') as fo:
                    fo.write(fi.read())
        rlog = open(log, encoding='utf-8', errors='replace').read().splitlines() if os.path.exists(log) else []
        rep['runtime_log'] = rlog[-60:] or None
        trip = [l for l in rlog if 'TRIPWIRE' in l or 'FATAL' in l]
        if trip or (exited is not None and exited & 0xFFFFFFF0 == 0xDEAD4000):
            rep.setdefault('tripwire', dict(exit_code=hex(exited) if exited is not None else None, log=trip))
        time.sleep(3)
        ok_o, out_o = P.guard(ORIG_SNAPSHOT, ORIGINAL); ok_t, out_t = P.guard('testbed_2026-11-20', TESTBED)
        rep['guard_after'] = dict(original_clean=ok_o, original=out_o[-3:], testbed_clean=ok_t, testbed=out_t[-10:])
        if not ok_o:                                            # user-approved 2026-11-28: undo testbed writes to Steam Cloud
            ok_o = self.restore_cloud(out_o, out)
        tb_bins = all(D.sha(os.path.join(TESTBED, D.FILES[n])) == D.fingerprint()[D.FP_NAMES[n]] for n in D.FILES)
        sc = rep.get('scenario', {})
        crit = dict(entry_checks=entry_ok and len(entries) == 3,
                    session_completed=bool(sc.get('completed')),
                    two_local_players=sc.get('2p', {}).get('humans', 0) >= 2 and sc.get('changelevel', {}).get('humans', 0) >= 2,
                    **({'four_local_players': sc.get('4p', {}).get('humans', 0) >= 4 and sc.get('changelevel', {}).get('humans', 0) >= 4}
                       if self.mode == 'p4' and self.args.players in (0, 4) else {}),
                    **({'three_local_players': sc.get('3p', {}).get('humans', 0) >= 3 and sc.get('changelevel', {}).get('humans', 0) >= 3}
                       if self.mode == 'p12' and self.args.players != 2 else {}),
                    no_stop=self.stop_reason is None,
                    no_unlisted_fatal_exception=not any(int(e['code'], 16) in FATAL and (e['module'] in GAME_MODS or e['module'] is None) and
                                                        (e['code'], e['module'], e['rva']) not in self.benign for e in self.exceptions),
                    original_unchanged=ok_o, testbed_binaries_unchanged=tb_bins)
        # the process must have ended by our own TerminateProcess: 0 from the scenario, 0x4C344B21 from a monitor stop
        crit['exit_by_launcher'] = exited == 0 or (exited == 0x4C344B21 and self.stop_reason is not None)
        if self.patched:
            crit['inject'] = bool(rep.get('inject', {}).get('ok'))
            crit['no_tripwire'] = 'tripwire' not in rep
        rep['criteria'] = crit; rep['automated_pass'] = all(crit.values())
        rep['finished'] = time.strftime('%Y-%m-%d %H:%M:%S')
        json.dump(rep, open(out, 'w'), indent=1)
        for k, v in crit.items():
            print('%-30s %s' % (k, v))
        print('AUTOMATED %s (%s); report %s' % ('PASS' if rep['automated_pass'] else 'FAIL', self.mode, out))
        print('testbed changes:', out_t[-6:])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('mode', choices=['baseline', 'p11', 'p12', 'p4'])
    ap.add_argument('out')
    ap.add_argument('--hold-1p', type=float, default=60)
    ap.add_argument('--splitmode', type=int, choices=[0, 1, 2], default=1, help='ss_splitmode for 2 players (1 = top/bottom)')
    ap.add_argument('--width', type=int, default=1280, help='game window width (-w)')
    ap.add_argument('--height', type=int, default=720, help='game window height (-h)')
    ap.add_argument('--menu-only', type=int, default=0, metavar='S', help='stay at the main menu for S seconds (manual checks); no session')
    ap.add_argument('--players', type=int, choices=[2, 3, 4], default=0, help='p12/p4: connect straight to N local players and stay at N')
    ap.add_argument('--direct-3p', action='store_true', help='p12: connect_splitscreen straight to 3 (skip the 2-player phase)')
    ap.add_argument('--hold-2p', type=float, default=360)   # ~8 min total with --hold-1p 60 and map loads
    ap.add_argument('--benign', help='baseline report: its exceptions are the known-benign list')
    a = ap.parse_args()
    if a.mode in ('p11', 'p12', 'p4') and not a.benign:
        print('note: no --benign baseline report; every fatal exception in a game module stops the test')
    Session(a.mode, a).run(a.out)


if __name__ == '__main__':
    main()
