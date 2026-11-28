"""Export the P1.0 verify spec (plain text, parsed by src/l4d2_4p/l4d2_4p.cpp). Read-only.

Records (one per line, hex without 0x, '#' comments):
  MODULE <name> <pref_base> <size_of_image> <timestamp> <entry_rva> <text_rva> <text_size> <text_fnv1a64>
      text hash = FNV-1a 64 of the .text bytes with relocations UNDONE (i.e. the bytes as in the file), so the
      DLL can check the in-memory code at any load base.
  IMM <name> <rva> <hexbytes>      expected bytes at rva (file bytes; DLL undoes relocation in the range first)
  REF <name> <site_rva> <target_rva>   dword at site == base + target_rva
  END <name> <site_rva> <target_rva>   some dword in [site, site+8) == base + target_rva
Usage: python export_verify_spec.py <patchlist.json> <out.txt>"""
import json, os, sys
import pefile

GAME = r'D:/L4D2-4P-testbed/Left 4 Dead 2'
MODS = {'engine.dll': 'bin/engine.dll', 'server.dll': 'left4dead2/bin/server.dll', 'client.dll': 'left4dead2/bin/client.dll'}


def fnv1a64(b):
    h = 0xcbf29ce484222325
    for x in b:
        h = ((h ^ x) * 0x100000001b3) & 0xffffffffffffffff
    return h


def module_line(name):
    pe = pefile.PE(os.path.join(GAME, MODS[name]), fast_load=True)
    oh = pe.OPTIONAL_HEADER
    t = next(s for s in pe.sections if s.Name.rstrip(b'\0') == b'.text')
    size = min(t.SizeOfRawData, t.Misc_VirtualSize)
    data = pe.get_memory_mapped_image()[t.VirtualAddress:t.VirtualAddress + size]
    return (f'MODULE {name} {oh.ImageBase:x} {oh.SizeOfImage:x} {pe.FILE_HEADER.TimeDateStamp:x} {oh.AddressOfEntryPoint:x} '
            f'{t.VirtualAddress:x} {size:x} {fnv1a64(data):016x}'), oh.ImageBase


def main(pl_path, out):
    pl = json.load(open(pl_path))
    lines = [f'# P1.0 verify spec from {os.path.basename(pl_path)} ({pl["status"][:60]})']
    pref = {}
    for n in MODS:
        l, b = module_line(n); lines.append(l); pref[n] = b
    cnt = dict(IMM=0, REF=0, END=0)
    for e in pl['entries']:
        m = e.get('module')
        if e['kind'] == 'immediate':
            lines.append(f"IMM {m} {int(e['va'], 16) - pref[m]:x} {e['expected']}"); cnt['IMM'] += 1
        elif e['kind'] in ('redirect_range', 'relocate_object'):
            for r in e['ref_sites']:
                lines.append(f"REF {m} {int(r['site'], 16) - pref[m]:x} {int(r['target'], 16) - pref[m]:x}"); cnt['REF'] += 1
            for x in e.get('end_ptr_sites', []):
                lines.append(f"END {m} {int(x['site'], 16) - pref[m]:x} {int(e['hi'], 16) - pref[m]:x}"); cnt['END'] += 1
    open(out, 'w', newline='\n').write('\n'.join(lines) + '\n')
    print(out, cnt)


if __name__ == '__main__':
    main(*sys.argv[1:3])
