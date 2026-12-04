"""Port a runtime patch spec from the testbed build to a new Steam build of engine/client/server (read-only on the game).

Every address-bearing field is mapped with tools/port_map.py and checked against the new image bytes; any record that
cannot be mapped and verified fails the run (nothing is written). Records:
  MODULE   rebuilt from the new image (same fields as export_verify_spec.py)
  REF/END  site mapped as code (or data), target as data; new dword at the site must be pref + new target, relocated
  IMM      site mapped; new bytes must equal the recorded bytes
  STORE    lo mapped as data (.data is 1:1, asserted by the mapper); copy_len/new_size unchanged
  W        rva mapped; expected = new file bytes; reloc offsets must be the same and each relocated dword must be the
           mapped old one; other differing bytes must be rel32 operands whose old target maps to the new target;
           replacement bytes copied from such operands follow them; literal rel branches in the replacement that leave
           the write window must keep their target
  TRAMP    code unchanged (displaced instructions carry no address: those are fixups); fixups remapped
  fixups   F:...:<addend>:<terms>: base term (CB/SB/EB) with sign +1: addend is an RVA of that module -> mapped;
           sign -1: -addend must be a .data RVA (unchanged)
  SPEC     sha256 of the ported records, same stage; CTR/SIDEPAGE copied
Also checks coverage: every relocated reference in the NEW .text into a STORE range [lo, lo+copy_len] is a ported
REF/END/W site, unless its old counterpart was also outside the spec (listed).
Usage: python port_spec.py <old_game_dir> <new_game_dir> <in_spec> <out_spec>"""
import collections, hashlib, os, struct, sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
sys.path.insert(0, os.path.dirname(__file__))
from port_map import Mapper, Unmapped, PREF, FILES

BASE = {'CB': 'client.dll', 'SB': 'server.dll', 'EB': 'engine.dll'}
cs = Cs(CS_ARCH_X86, CS_MODE_32)
cs.detail = True
problems = []


def fnv1a64(b):
    h = 0xcbf29ce484222325
    for x in b:
        h = ((h ^ x) * 0x100000001b3) & 0xffffffffffffffff
    return h


def module_line(img, name):
    pe = img.pe
    oh = pe.OPTIONAL_HEADER
    t = next(s for s in pe.sections if s.Name.rstrip(b'\0') == b'.text')
    size = min(t.SizeOfRawData, t.Misc_VirtualSize)
    data = img.raw[t.VirtualAddress:t.VirtualAddress + size]
    return (f'MODULE {name} {oh.ImageBase:x} {oh.SizeOfImage:x} {pe.FILE_HEADER.TimeDateStamp:x} {oh.AddressOfEntryPoint:x} '
            f'{t.VirtualAddress:x} {size:x} {fnv1a64(data):016x}')


def port_fix(M, f, own):
    _, at, kind, div, add, terms = f.split(':')
    add = int(add)
    for t in terms.split(','):
        sym, sign = t.split('*')
        if sym in BASE:
            mod = BASE[sym]
            if int(sign) == 1:
                add = M.any(mod, add)
            else:
                assert M.old[mod].section_of(-add) == '.data', ('negative base addend not .data', f)
    return ':'.join(['F', at, kind, div, str(add), terms])


def site(M, mod, rva):
    return M.code(mod, rva) if M.old[mod].section_of(rva) == '.text' else M.data(mod, rva)


def port_w(M, p, stats):
    mod, rva, exp, rl, rep = p[1], int(p[2], 16), bytes.fromhex(p[3]), p[4], bytearray.fromhex(p[5])
    o, n = M.old[mod], M.new[mod]
    nr = site(M, mod, rva)
    L = len(exp)
    assert o.raw[rva:rva + L] == exp, ('old expected mismatch', p[:3])
    new = n.raw[nr:nr + L]
    ro = sorted(k for k in range(L) if rva + k in o.relocs)
    rn = sorted(k for k in range(L) if nr + k in n.relocs)
    ro_spec = [] if rl == '-' else [int(x, 16) for x in rl.split(',')]
    assert ro == ro_spec, ('old reloc offs', p[:3], ro, ro_spec)
    assert ro == rn, ('reloc offs changed', p[:3], ro, rn)
    covered = set()
    for k in ro:
        assert M.any(mod, o.dword(rva + k) - PREF) == n.dword(nr + k) - PREF, ('reloc target', p[:3], k)
        covered |= set(range(k, k + 4))
    diff = [k for k in range(L) if exp[k] != new[k] and k not in covered]
    rel_ops = []
    for k in diff:
        if any(s <= k < s + 4 for s in rel_ops):
            continue
        ok = False
        for s in range(max(0, k - 3), k + 1):
            if s + 4 > L or s in rel_ops:
                continue
            to = rva + s + 4 + struct.unpack_from('<i', exp, s)[0]
            tn = nr + s + 4 + struct.unpack_from('<i', new, s)[0]
            try:
                if o.section_of(to) == '.text' and M.code(mod, to) == tn:
                    rel_ops.append(s); ok = True; break
            except Unmapped:
                pass
        assert ok, ('unexplained byte change', p[:3], k, exp.hex(), new.hex())
    for s in rel_ops:   # replacement keeping the original operand
        if rep[s:s + 4] == exp[s:s + 4]:
            rep[s:s + 4] = new[s:s + 4]; stats['W rel32 kept'] += 1
        elif any(rep[x] == exp[x] for x in range(s, s + 4)):
            raise AssertionError(('replacement partly keeps a rel32', p[:3]))
    fixes = [port_fix(M, f, mod) for f in p[6:]]
    fixed = set()
    for f in p[6:]:
        at = int(f.split(':')[1], 16); fixed |= set(range(at, at + 4))
    # literal relative branches in the replacement that leave the window: their target must not move relative to the site
    for ins in cs.disasm(bytes(rep), PREF + rva):
        if ins.group(1) or ins.group(2) or ins.group(7):   # jump / call / relative
            off = ins.address - PREF - rva
            if set(range(off, off + ins.size)) & fixed:
                continue
            if ins.op_str.startswith('0x'):
                tgt = int(ins.op_str, 16) - PREF
                if not (rva <= tgt <= rva + L):
                    assert M.code(mod, tgt) - tgt == nr - rva, ('literal branch out of window moves', p[:3], ins.mnemonic, ins.op_str)
                    stats['W literal branch out, same delta'] += 1
    if nr - rva:
        stats['W moved'] += 1
    if new != exp:
        stats['W expected changed'] += 1
    return ' '.join(['W', mod, '%x' % nr, new.hex(), rl, rep.hex()] + fixes)


def coverage(M, spec_sites, stores, ported_sites):
    """Relocated references from .text into [lo, lo+copy_len] of any STORE, old vs new."""
    out = {}
    for tag, imgs, sites in (('old', M.old, spec_sites), ('new', M.new, ported_sites)):
        extra = collections.defaultdict(list)
        for mod, lo, cl in stores:
            img = imgs[mod]
            tlo, thi = img.sec['.text']
            for r in img.relocs:
                if tlo <= r < thi:
                    v = img.dword(r) - PREF
                    lo2 = lo if tag == 'old' else M.data(mod, lo)
                    if lo2 <= v <= lo2 + cl and (mod, r) not in sites:
                        extra[mod].append(r)
        out[tag] = {m: sorted(set(v)) for m, v in extra.items()}
    return out


def main(old_root, new_root, src, dst):
    M = Mapper(old_root, new_root)
    stats = collections.Counter()
    out, spec_sites, ported_sites, stores = [], set(), set(), []
    for line in open(src):
        p = line.split()
        if not p or p[0].startswith('#'):
            out.append(line.rstrip('\n')); continue
        k = p[0]
        try:
            if k == 'SPEC':
                out.append(None); stage = p[2]
            elif k == 'MODULE':
                out.append(module_line(M.new[p[1]], p[1]))
            elif k in ('REF', 'END'):
                mod, s, t = p[1], int(p[2], 16), int(p[3], 16)
                ns, nt = site(M, mod, s), M.data(mod, t)
                if k == 'REF':
                    assert M.old[mod].dword(s) == PREF + t and M.new[mod].dword(ns) == PREF + nt and ns in M.new[mod].relocs, line
                else:
                    assert any(M.new[mod].dword(ns + d) == PREF + nt for d in range(5)), line
                spec_sites.add((mod, s)); ported_sites.add((mod, ns))
                out.append('%s %s %x %x' % (k, mod, ns, nt))
            elif k == 'IMM':
                mod, s, b = p[1], int(p[2], 16), bytes.fromhex(p[3])
                ns = site(M, mod, s)
                assert M.new[mod].raw[ns:ns + len(b)] == b, line
                out.append('IMM %s %x %s' % (mod, ns, p[3]))
            elif k == 'STORE':
                lo = int(p[3], 16); nlo = M.data(p[2], lo)
                assert M.old[p[2]].section_of(lo) == '.data' and nlo == lo, line
                stores.append((p[2], lo, int(p[4], 16)))
                out.append(' '.join(p[:3] + ['%x' % nlo] + p[4:]))
            elif k == 'TRAMP':
                out.append(' '.join(p[:4] + [port_fix(M, f, p[2]) for f in p[4:]]))
            elif k == 'W':
                l2 = port_w(M, p, stats)
                spec_sites.add((p[1], int(p[2], 16))); ported_sites.add((p[1], int(l2.split()[2], 16)))
                for d in range(1, len(p[3]) // 2):
                    spec_sites.add((p[1], int(p[2], 16) + d)); ported_sites.add((p[1], int(l2.split()[2], 16) + d))
                out.append(l2)
            elif k in ('CTR', 'SIDEPAGE'):
                out.append(line.rstrip('\n'))
            else:
                raise AssertionError('unknown record ' + k)
            stats[k] += 1
        except (Unmapped, AssertionError) as e:
            problems.append('%s: %s' % (line.strip()[:100], e))
    cov = coverage(M, spec_sites, stores, ported_sites)
    for tag in ('old', 'new'):
        for m, v in cov[tag].items():
            print('coverage %s %s: %d store refs outside the spec' % (tag, m, len(v)))
    for m, v in cov['new'].items():
        mapped_old, unmapped_tgt = set(), collections.Counter()
        for r in cov['old'].get(m, []):
            try:
                mapped_old.add(M.code(m, r))
            except Unmapped:   # changed/duplicated code: matched below by referenced address (.data is 1:1)
                unmapped_tgt[M.old[m].dword(r)] += 1
        new_only = []
        for r in v:
            if r in mapped_old:
                continue
            t = M.new[m].dword(r)
            if unmapped_tgt[t]:
                unmapped_tgt[t] -= 1; print('coverage: %s new %x matched an unmapped old exclusion by target %x' % (m, r, t))
            else:
                new_only.append(r)
        if new_only:
            problems.append('coverage: %s new store refs not in the spec and not in the old exclusions: %s'
                            % (m, ' '.join('%x' % r for r in new_only)))
    for k2, v in sorted(stats.items()):
        print(k2, v)
    if problems:
        print('%d PROBLEMS, nothing written' % len(problems))
        for x in problems[:60]:
            print('  ' + x)
        return 1
    body = '\n'.join(x for x in out if x is not None) + '\n'
    sha = hashlib.sha256(body.encode()).hexdigest()
    hdr = '# Ported from %s by tools/port_spec.py (old build %s -> new build %s)\n' % (
        os.path.basename(src), ' '.join('%s:%x' % (m, M.old[m].pe.FILE_HEADER.TimeDateStamp) for m in M.old),
        ' '.join('%s:%x' % (m, M.new[m].pe.FILE_HEADER.TimeDateStamp) for m in M.new))
    text = hdr + '\n'.join(('SPEC %s %s' % (sha, stage)) if x is None else x for x in out) + '\n'
    open(dst, 'w', newline='\n').write(text)
    print('written', dst, 'SPEC', sha)
    return 0


if __name__ == '__main__':
    sys.exit(main(*sys.argv[1:5]))
