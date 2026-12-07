// l4d2_4p.dll - Left 4 Dead 2 four-player split-screen runtime.  Stage P1.1: apply the cap-2 patch set.
//
// Loaded into left4dead2.exe (testbed copy, -insecure) before client.dll/server.dll. It registers an ntdll DLL-load
// notification. When engine.dll / server.dll / client.dll are mapped (relocated, before their DllMain):
//   1. VERIFY gate (P1.0 logic, spec tools/export_verify_spec.py records): PE identity, .text hash with relocations
//      undone, every expected immediate / redirected reference / end pointer.
//   2. PATCH (spec tools/export_patch_spec.py records): only if the gate passed for that module AND every expected
//      byte of every write for that module matches. All or nothing per module; nothing is ever written to a module that
//      failed. If the second module fails after the first was patched, the process is terminated (no half-patched game).
//      Order: new storage (M1/M2) -> trampolines (written RW, then made RX) -> site writes.
// Tripwires: SetActiveSplitScreenPlayerSlot(slot >= max) terminates (0xDEAD4005, engine vtable hook, see below);
// the side arena is PAGE_NOACCESS except the spec's SIDEPAGE pages (none in P1.1; the slot-2 pages in P1.2);
// a 10 s thread runs HeapValidate on every process heap (0xDEAD4006) (no cap-2 path reaches it, docs/phase2i-patchspec.md 3.3);
// a vectored handler logs and terminates on `ud2` inside a trampoline or an access violation in the side arena.
// Counters (CTR_BASE) live in the exported status block, read by the launcher.
// Every modification is listed in docs/phase2k-p11-build.md.
//
// Environment: L4D2_4P_SPEC (spec path, required), L4D2_4P_LOG (log path, required).
// Refuses unless the process is left4dead2.exe with -insecure. The offline self-test is a SEPARATE build
// (-DL4D2_4P_SELFTEST_BUILD -> build/l4d2_4p_selftest.dll, status.selftest_build = 1); the launcher refuses that build.
// Build: i686-w64-mingw32-clang++ -O2 -static -shared -o l4d2_4p.dll l4d2_4p.cpp
#include <windows.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <stdarg.h>
#include <stddef.h>

#ifdef L4D2_4P_SELFTEST_BUILD
#define SELFTEST_BUILD 1
#else
#define SELFTEST_BUILD 0
#endif

// ---------------------------------------------------------------- exported status (read by the launcher)
enum { NCTR = 96 };
struct ModStatus {
    char name[16];
    uint32_t seen, base, when_ms, via_notify;  // via_notify: 1 = load notification, 2 = already loaded at attach
    uint32_t ident_ok, text_ok, imm_ok, imm_bad, ref_ok, ref_bad, end_ok, end_bad;
};
struct Status {                                  // v2 = v1 + fields appended after mod[3]
    uint32_t magic, version, active, refused_reason, spec_lines, errors;
    ModStatus mod[3];
    uint32_t stage, selftest_build, side_arena, patched_mask, writes_done, tramps_placed, stores_placed;
    uint32_t trap_code, trap_eip, trap_addr, trap_regs[8];   // eax ecx edx ebx esp ebp esi edi
    uint32_t ctr_n;
    uint8_t ctr_expect[NCTR];                    // 1 = counter may be non-zero at cap 2 (docs/phase2i-patchspec.md 3.3)
    uint32_t ctr[NCTR];                          // CTR_BASE
    char spec_sha[68];
    // v3: active-slot tripwire (CSplitScreen::SetActiveSplitScreenPlayerSlot, docs/phase2l-p11-hud-regression.md)
    uint32_t slot_hooked, slot_calls, slot_neg_calls, slot_trap_slot, slot_trap_max, slot_trap_caller;
    // v4 (P1.2): stage cap, engine max history, periodic HeapValidate
    uint32_t cap, slot_first_ms, slot_max_last, slot_max_changes, slot_max_change_ms[4], slot_max_change_val[4];
    uint32_t heap_checks, heap_bad, heap_bad_handle, side_rw_pages;
    uint32_t m6_players, m6_witch, m6_bad_size;                 // M6 allocation probe (P1.2)
    // M8 helper activity: calls, split player found for slot 2, eye added (PVS / origin) for slot 2
    uint32_t sv_calls, sv_found2, sv_added2, v345_calls, v345_found2, v345_added2;
    uint32_t slot_pairs;                                        // distinct (caller, slot) pairs seen by the tripwire
};
extern "C" __declspec(dllexport) volatile Status g_l4d2_4p_status = {0x50344c34 /* '4L4P' */, 4};
// Offsets read by tools/p11_launcher.py (STATUS_OFF there).
static_assert(offsetof(Status, stage) == 216 && offsetof(Status, trap_code) == 244 && offsetof(Status, ctr_n) == 288 &&
              offsetof(Status, ctr_expect) == 292 && offsetof(Status, ctr) == 388 && offsetof(Status, spec_sha) == 772 &&
              offsetof(Status, slot_hooked) == 840 && offsetof(Status, cap) == 864 &&
              offsetof(Status, heap_checks) == 912 && offsetof(Status, m6_players) == 928 &&
              offsetof(Status, sv_calls) == 940 && sizeof(Status) == 968, "status layout");

// ---------------------------------------------------------------- logging
static HANDLE g_log = INVALID_HANDLE_VALUE;
static DWORD g_t0;
static void logf(const char *fmt, ...) {
    if (g_log == INVALID_HANDLE_VALUE) return;
    char buf[1024];
    int n = snprintf(buf, sizeof buf, "[%7lu ms] ", (unsigned long)(GetTickCount() - g_t0));
    va_list ap; va_start(ap, fmt);
    n += vsnprintf(buf + n, sizeof buf - n, fmt, ap);
    va_end(ap);
    if (n > (int)sizeof buf - 2) n = sizeof buf - 2;
    buf[n++] = '\n';
    DWORD w; WriteFile(g_log, buf, n, &w, nullptr); FlushFileBuffers(g_log);
}

static void die(uint32_t code, const char *why) {
    logf("FATAL %s - terminating process (code %08x)", why, code);
    TerminateProcess(GetCurrentProcess(), code);
}

// ---------------------------------------------------------------- spec
enum { R_IMM, R_REF, R_END };
struct Rec { uint8_t kind, mod; uint16_t len; uint32_t rva, target; uint32_t bytes_off; };
struct ModSpec { char name[16]; uint32_t pref, size, stamp, entry, text_rva, text_size; uint64_t text_hash; };
enum { S_CB, S_SB, S_SA, S_CT, S_T, S_S, S_HSV, S_HV345, S_HHUD, S_HSLOT, S_CAP, S_HM6, S_HLAY3, S_EB, S_HPAD, S_HCOND };
struct Term { uint8_t sym; int8_t sign; uint16_t idx; };
struct Fix { uint16_t at; char kind; uint8_t div, nt; int32_t addend; Term t[3]; };
struct Tramp { uint8_t mod; uint16_t len; uint32_t code_off, fix0, nfix; uint8_t *addr; };
struct Store { uint8_t mod; uint32_t lo, copy, size, align; uint8_t *addr; };
struct Wr { uint8_t mod; uint16_t len; uint32_t rva, exp_off, rep_off, relocmask, fix0, nfix; };

static ModSpec g_mods[3]; static int g_nmods;
static Rec *g_recs; static int g_nrecs; static uint8_t *g_bytes; static uint32_t g_nbytes;
static Fix *g_fix; static uint32_t g_nfix;
static Tramp *g_tr; static int g_ntr;
static Store *g_st; static int g_nst;
static Wr *g_wr; static int g_nwr;
static char g_stage[8];
static uint8_t *g_base[3];                     // load address per module (set when seen)
static uint8_t *g_side;                        // SIDE_ARENA
static const uint32_t SIDE_SIZE = 0xa000;
static uint32_t g_side_rw;                     // bit n = side-arena page n read/write (SIDEPAGE records; P1.1: none)
static bool g_refuse_patch;                    // set once anything fails: no further module gets patched
static struct { uint8_t *p; uint32_t n; } g_pools[8]; static int g_npools;

static int mod_index(const char *n) {
    for (int i = 0; i < g_nmods; ++i) if (!_stricmp(g_mods[i].name, n)) return i;
    return -1;
}

static void *halloc(size_t n) { return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, n ? n : 1); }

static uint32_t put_hex(const char *hex) {     // append hex bytes to g_bytes, return offset
    uint32_t off = g_nbytes, n = (uint32_t)strlen(hex) / 2;
    for (uint32_t i = 0; i < n; ++i) { char t[3] = {hex[2 * i], hex[2 * i + 1], 0}; g_bytes[g_nbytes++] = (uint8_t)strtoul(t, nullptr, 16); }
    return off;
}

static bool parse_fix(char *tok, Fix &f) {       // F:<at>:<a|r>:<div>:<addend>:<sym>*<sign>[,...]
    char *s = nullptr, *p = strtok_r(tok, ":", &s);
    if (!p || strcmp(p, "F")) return false;
    char *at = strtok_r(nullptr, ":", &s), *k = strtok_r(nullptr, ":", &s), *dv = strtok_r(nullptr, ":", &s),
         *ad = strtok_r(nullptr, ":", &s), *terms = strtok_r(nullptr, ":", &s);
    if (!at || !k || !dv || !ad || !terms) return false;
    f.at = (uint16_t)strtoul(at, nullptr, 16); f.kind = k[0]; f.div = (uint8_t)atoi(dv); f.addend = (int32_t)strtol(ad, nullptr, 10);
    if ((f.kind != 'a' && f.kind != 'r') || !f.div) return false;
    f.nt = 0;
    char *s2 = nullptr;
    for (char *t = strtok_r(terms, ",", &s2); t; t = strtok_r(nullptr, ",", &s2)) {
        if (f.nt == 3) return false;
        char *star = strchr(t, '*'); if (!star) return false;
        *star = 0; Term &x = f.t[f.nt++]; x.sign = (int8_t)atoi(star + 1); x.idx = 0;
        if (x.sign != 1 && x.sign != -1) return false;
        if (!strcmp(t, "CB")) x.sym = S_CB; else if (!strcmp(t, "SB")) x.sym = S_SB; else if (!strcmp(t, "SA")) x.sym = S_SA;
        else if (!strcmp(t, "CT")) x.sym = S_CT; else if (!strcmp(t, "H_SV")) x.sym = S_HSV;
        else if (!strcmp(t, "H_V345")) x.sym = S_HV345; else if (!strcmp(t, "H_HUD")) x.sym = S_HHUD;
        else if (!strcmp(t, "H_SLOT")) x.sym = S_HSLOT;
        else if (!strcmp(t, "CAP")) x.sym = S_CAP;
        else if (!strcmp(t, "H_M6")) x.sym = S_HM6;
        else if (!strcmp(t, "EB")) x.sym = S_EB;
        else if (!strcmp(t, "H_PAD")) x.sym = S_HPAD;
        else if (!strcmp(t, "H_HUDCOND")) x.sym = S_HCOND;                           // engine.dll load address
        else if (!strcmp(t, "H_LAYOUT3")) x.sym = S_HLAY3;                 // value = stage cap (P1.1 2, P1.2 3)
        else if (t[0] == 'T') { x.sym = S_T; x.idx = (uint16_t)atoi(t + 1); }
        else if (t[0] == 'S') { x.sym = S_S; x.idx = (uint16_t)atoi(t + 1); }
        else return false;
    }
    return f.nt > 0;
}

static uint32_t parse_fixes(char **save, uint32_t *n) {   // remaining tokens of the line
    uint32_t f0 = g_nfix; *n = 0;
    for (char *t = strtok_r(nullptr, " ", save); t; t = strtok_r(nullptr, " ", save)) {
        if (!parse_fix(t, g_fix[g_nfix])) { logf("spec: bad fixup token"); g_l4d2_4p_status.errors++; continue; }
        ++g_nfix; ++*n;
    }
    return f0;
}

static bool load_spec(const wchar_t *path) {
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) { logf("spec: cannot open (err %lu)", GetLastError()); return false; }
    DWORD sz = GetFileSize(f, nullptr), rd = 0;
    char *txt = (char *)halloc(sz + 1);
    ReadFile(f, txt, sz, &rd, nullptr); CloseHandle(f); txt[rd] = 0;
    int cap = 1; for (DWORD i = 0; i < rd; ++i) cap += txt[i] == '\n';
    g_recs = (Rec *)halloc(cap * sizeof(Rec)); g_tr = (Tramp *)halloc(cap * sizeof(Tramp));
    g_st = (Store *)halloc(cap * sizeof(Store)); g_wr = (Wr *)halloc(cap * sizeof(Wr));
    g_fix = (Fix *)halloc((rd / 8 + 16) * sizeof(Fix));           // a fixup token is > 8 characters
    g_bytes = (uint8_t *)halloc(rd / 2 + 16);
    char *save = nullptr;
    for (char *line = strtok_r(txt, "\n", &save); line; line = strtok_r(nullptr, "\n", &save)) {
        if (line[0] == '#' || !line[0]) continue;
        g_l4d2_4p_status.spec_lines++;
        char *ls = nullptr, *kind = strtok_r(line, " ", &ls), *a1 = strtok_r(nullptr, " ", &ls);
        if (!kind || !a1) continue;
        if (!strcmp(kind, "SPEC")) {
            strncpy((char *)g_l4d2_4p_status.spec_sha, a1, 64);
            if (char *stg = strtok_r(nullptr, " ", &ls)) strncpy(g_stage, stg, 7);
            continue;
        }
        if (!strcmp(kind, "SIDEPAGE")) {                           // SIDEPAGE <page> <1 = read/write>  (default no-access)
            uint32_t pg = strtoul(a1, nullptr, 16); char *rw = strtok_r(nullptr, " ", &ls);
            if (pg >= SIDE_SIZE / 0x1000 || !rw) { g_l4d2_4p_status.errors++; continue; }
            if (atoi(rw)) g_side_rw |= 1u << pg;
            continue;
        }
        if (!strcmp(kind, "CTR")) {
            uint32_t i = strtoul(a1, nullptr, 16); char *e = strtok_r(nullptr, " ", &ls), *nm = strtok_r(nullptr, " ", &ls);
            if (i < NCTR && e) { g_l4d2_4p_status.ctr_expect[i] = (uint8_t)atoi(e); if (i + 1 > g_l4d2_4p_status.ctr_n) g_l4d2_4p_status.ctr_n = i + 1; }
            (void)nm; continue;
        }
        if (!strcmp(kind, "TRAMP") || !strcmp(kind, "STORE")) {  // <n> <module> ...
            int n = atoi(a1); char *mn = strtok_r(nullptr, " ", &ls); int mi = mn ? mod_index(mn) : -1;
            if (mi < 0) { g_l4d2_4p_status.errors++; continue; }
            if (kind[0] == 'T') {
                if (n != g_ntr) { logf("spec: TRAMP out of order"); g_l4d2_4p_status.errors++; continue; }
                Tramp &t = g_tr[g_ntr++]; t.mod = (uint8_t)mi;
                char *hex = strtok_r(nullptr, " ", &ls); if (!hex) { g_l4d2_4p_status.errors++; continue; }
                t.len = (uint16_t)(strlen(hex) / 2); t.code_off = put_hex(hex); t.fix0 = parse_fixes(&ls, &t.nfix);
            } else {
                if (n != g_nst) { logf("spec: STORE out of order"); g_l4d2_4p_status.errors++; continue; }
                Store &s = g_st[g_nst++]; s.mod = (uint8_t)mi;
                char *lo = strtok_r(nullptr, " ", &ls), *cp = strtok_r(nullptr, " ", &ls), *ns = strtok_r(nullptr, " ", &ls), *al = strtok_r(nullptr, " ", &ls);
                if (!al) { g_l4d2_4p_status.errors++; continue; }
                s.lo = strtoul(lo, nullptr, 16); s.copy = strtoul(cp, nullptr, 16); s.size = strtoul(ns, nullptr, 16); s.align = strtoul(al, nullptr, 16);
                if (s.copy > s.size || !s.align || (s.align & (s.align - 1))) { g_l4d2_4p_status.errors++; --g_nst; }
            }
            continue;
        }
        if (!strcmp(kind, "MODULE") && g_nmods < 3) {
            ModSpec &m = g_mods[g_nmods]; unsigned long long v[7] = {0};
            for (int i = 0; i < 7; ++i) { char *t = strtok_r(nullptr, " ", &ls); if (t) v[i] = strtoull(t, nullptr, 16); }
            strncpy(m.name, a1, 15); m.pref = (uint32_t)v[0]; m.size = (uint32_t)v[1]; m.stamp = (uint32_t)v[2];
            m.entry = (uint32_t)v[3]; m.text_rva = (uint32_t)v[4]; m.text_size = (uint32_t)v[5]; m.text_hash = v[6];
            strncpy((char *)g_l4d2_4p_status.mod[g_nmods].name, a1, 15);
            ++g_nmods; continue;
        }
        int mi = mod_index(a1); if (mi < 0) continue;
        char *b1 = strtok_r(nullptr, " ", &ls), *b2 = strtok_r(nullptr, " ", &ls);
        if (!b1 || !b2) { g_l4d2_4p_status.errors++; continue; }
        if (!strcmp(kind, "W")) {                                   // W <mod> <rva> <exp> <relocs|-> <repl> <fix>*
            char *rl = strtok_r(nullptr, " ", &ls), *rp = strtok_r(nullptr, " ", &ls);
            Wr &w = g_wr[g_nwr]; w.mod = (uint8_t)mi; w.rva = strtoul(b1, nullptr, 16); w.len = (uint16_t)(strlen(b2) / 2);
            if (!rl || !rp || strlen(rp) != strlen(b2) || w.len > 32 || !w.len) { logf("spec: bad W line"); g_l4d2_4p_status.errors++; continue; }
            w.exp_off = put_hex(b2); w.rep_off = put_hex(rp); w.relocmask = 0;
            if (strcmp(rl, "-")) { char *s3 = nullptr; for (char *o = strtok_r(rl, ",", &s3); o; o = strtok_r(nullptr, ",", &s3)) w.relocmask |= 1u << strtoul(o, nullptr, 16); }
            w.fix0 = parse_fixes(&ls, &w.nfix);
            ++g_nwr; continue;
        }
        Rec &r = g_recs[g_nrecs]; r.mod = (uint8_t)mi;
        if (!strcmp(kind, "IMM")) {
            r.kind = R_IMM; r.rva = strtoul(b1, nullptr, 16); r.len = (uint16_t)(strlen(b2) / 2); r.bytes_off = put_hex(b2);
        } else if (!strcmp(kind, "REF") || !strcmp(kind, "END")) {
            r.kind = kind[0] == 'R' ? R_REF : R_END; r.rva = strtoul(b1, nullptr, 16); r.target = strtoul(b2, nullptr, 16);
        } else continue;
        ++g_nrecs;
    }
    HeapFree(GetProcessHeap(), 0, txt);
    logf("spec: %d modules, %d verify records, %d writes, %d trampolines, %d stores, %u fixups, %u counters, stage %s, sha %s",
         g_nmods, g_nrecs, g_nwr, g_ntr, g_nst, g_nfix, g_l4d2_4p_status.ctr_n, g_stage, (const char *)g_l4d2_4p_status.spec_sha);
    return g_nmods == 3 && !g_l4d2_4p_status.errors;
}

// ---------------------------------------------------------------- verification (read-only)
static uint32_t *reloc_slots(uint8_t *base, uint32_t *count) {
    auto dos = (IMAGE_DOS_HEADER *)base; auto nt = (IMAGE_NT_HEADERS32 *)(base + dos->e_lfanew);
    auto &dd = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    uint32_t n = 0, cap = dd.Size / 2 + 1;
    uint32_t *out = (uint32_t *)HeapAlloc(GetProcessHeap(), 0, cap * sizeof(uint32_t));
    for (uint32_t off = 0; off + 8 <= dd.Size;) {
        auto blk = (IMAGE_BASE_RELOCATION *)(base + dd.VirtualAddress + off);
        if (blk->SizeOfBlock < 8) break;
        auto ent = (uint16_t *)(blk + 1); uint32_t k = (blk->SizeOfBlock - 8) / 2;
        for (uint32_t i = 0; i < k; ++i)
            if ((ent[i] >> 12) == IMAGE_REL_BASED_HIGHLOW) out[n++] = blk->VirtualAddress + (ent[i] & 0xfff);
        off += blk->SizeOfBlock;
    }
    *count = n; return out;   // ascending within and across blocks for MSVC/clang images
}

// Turn buf (a copy of module bytes [rva0, rva0+len)) back into file bytes: for every relocation slot overlapping the
// window, take the full dword from the module, subtract the load delta, and copy back only the overlapping bytes
// (a slot may straddle either edge of the window).
static void unrelocate(uint8_t *buf, const uint8_t *base, uint32_t rva0, uint32_t len, const uint32_t *slots, uint32_t ns, uint32_t delta) {
    uint32_t lo = 0, hi = ns;                                    // first slot with slot+4 > rva0
    while (lo < hi) { uint32_t m = (lo + hi) / 2; if (slots[m] + 4 <= rva0) lo = m + 1; else hi = m; }
    for (uint32_t i = lo; i < ns && slots[i] < rva0 + len; ++i) {
        uint32_t s = slots[i], v; memcpy(&v, base + s, 4); v -= delta;
        uint8_t b[4]; memcpy(b, &v, 4);
        for (int k = 0; k < 4; ++k)
            if (s + k >= rva0 && s + k < rva0 + len) buf[s + k - rva0] = b[k];
    }
}

static uint64_t fnv1a64(const uint8_t *p, uint32_t n) {
    uint64_t h = 0xcbf29ce484222325ull;
    for (uint32_t i = 0; i < n; ++i) { h ^= p[i]; h *= 0x100000001b3ull; }
    return h;
}

static bool verify_module(int mi, uint8_t *base, uint32_t via) {
    ModSpec &m = g_mods[mi]; volatile ModStatus &st = g_l4d2_4p_status.mod[mi];
    st.seen = 1; st.base = (uint32_t)(uintptr_t)base; st.when_ms = GetTickCount() - g_t0; st.via_notify = via;
    auto nt = (IMAGE_NT_HEADERS32 *)(base + ((IMAGE_DOS_HEADER *)base)->e_lfanew);
    st.ident_ok = nt->OptionalHeader.SizeOfImage == m.size && nt->FileHeader.TimeDateStamp == m.stamp &&
                  nt->OptionalHeader.AddressOfEntryPoint == m.entry;
    uint32_t delta = (uint32_t)(uintptr_t)base - m.pref, ns = 0;
    uint32_t *slots = reloc_slots(base, &ns);
    uint8_t *copy = (uint8_t *)HeapAlloc(GetProcessHeap(), 0, m.text_size);
    memcpy(copy, base + m.text_rva, m.text_size);
    unrelocate(copy, base, m.text_rva, m.text_size, slots, ns, delta);
    uint64_t h = fnv1a64(copy, m.text_size);
    st.text_ok = h == m.text_hash;
    HeapFree(GetProcessHeap(), 0, copy);
    uint8_t tmp[512];
    for (int i = 0; i < g_nrecs; ++i) {
        Rec &r = g_recs[i]; if (r.mod != mi) continue;
        if (r.kind == R_IMM) {
            memcpy(tmp, base + r.rva, r.len); unrelocate(tmp, base, r.rva, r.len, slots, ns, delta);
            if (!memcmp(tmp, g_bytes + r.bytes_off, r.len)) st.imm_ok++; else { st.imm_bad++; logf("  IMM mismatch %s+%x", m.name, r.rva); }
        } else if (r.kind == R_REF) {
            uint32_t v; memcpy(&v, base + r.rva, 4);
            if (v == (uint32_t)(uintptr_t)base + r.target) st.ref_ok++; else { st.ref_bad++; logf("  REF mismatch %s+%x got %08x", m.name, r.rva, v); }
        } else {
            bool ok = false;
            for (int k = 0; k < 8 && !ok; ++k) { uint32_t v; memcpy(&v, base + r.rva + k, 4); ok = v == (uint32_t)(uintptr_t)base + r.target; }
            if (ok) st.end_ok++; else { st.end_bad++; logf("  END mismatch %s+%x", m.name, r.rva); }
        }
    }
    HeapFree(GetProcessHeap(), 0, slots);
    logf("%s base %08x via %s: ident %s text %s (%016llx) imm %u/%u ref %u/%u end %u/%u", m.name, st.base,
         via == 1 ? "notify" : "attach", st.ident_ok ? "ok" : "BAD", st.text_ok ? "ok" : "BAD", (unsigned long long)h,
         st.imm_ok, st.imm_ok + st.imm_bad, st.ref_ok, st.ref_ok + st.ref_bad, st.end_ok, st.end_ok + st.end_bad);
    return st.ident_ok && st.text_ok && !st.imm_bad && !st.ref_bad && !st.end_bad;
}

// ---------------------------------------------------------------- M8 helpers (server.dll; docs/phase2i-patchspec.md 7)
// Called from the M8 trampolines on every ClientSetupVisibility / CBasePlayer vf345 call. They only act for split slots
// 2 .. (server GetMaxSplitscreenPlayers()-1), so at cap 2 (P1.1) the loop body never runs.
struct Vec3 { float x, y, z; };
typedef int(__cdecl *GetMaxFn)();                                   // 0x100eec40: mov eax,N; ret (thiscall, no args)
typedef int(__thiscall *EntIndexFn)(void *);                        // 0x100253a0 CBaseEntity::entindex
typedef void *(__thiscall *SplitForEdictFn)(void *, int, int);      // engine vf117 (+0x1d4) GetSplitScreenPlayerForEdict
typedef void *(__thiscall *GetBaseEntFn)(void *);                   // IServerUnknown vf5 (+0x14)
typedef bool(__thiscall *BoolFn)(void *);                           // entity vf (+0x168)
typedef Vec3 *(__thiscall *EyePosFn)(void *, Vec3 *);               // entity vf (+0x230) EyePosition (sret)
typedef void(__thiscall *AddPVSFn)(void *, int, Vec3 *);            // 0x100c7ea0
typedef void(__thiscall *AddOriginFn)(void *, Vec3 *);              // engine vf (+0xf0) AddOriginToPVS

// Code RVAs called directly (not through the spec) that moved between game builds; data RVAs did not move
// (tools/port_map.py: .data equal after masking relocations). Picked by engine.dll's PE timestamp. The spec's MODULE
// gate admits only these builds, so nothing here runs on another one.
struct BuildRvas { uint32_t eng_stamp, srv_getmax, srv_addpvs, eng_pad2slot, eng_concmd_ctor, cli_hud_addcond,
                   mm_sess_vt, mm_kv_getname, mm_offline_cmd; };
static const BuildRvas BUILDS[] = {
    {0x6a440ed6, 0xeec40, 0xc7ea0, 0x1a2470, 0x282ab0, 0x1e0e90, 0x54e60, 0x301e0, 0x25840},   // testbed (2026-11-15)
    {0x6afcb59c, 0xeecf0, 0xc7f20, 0x1a24c0, 0x282c30, 0x1e0f10, 0x54ec0, 0x30220, 0x258c0}};  // Steam buildid 26770911
static const BuildRvas &bld() {
    static const BuildRvas *b = nullptr;
    if (!b) {
        uint32_t stamp = 0;
        if (uint8_t *e = (uint8_t *)GetModuleHandleW(L"engine.dll")) stamp = *(uint32_t *)(e + *(uint32_t *)(e + 0x3c) + 8);
        for (auto &x : BUILDS) if (x.eng_stamp == stamp) b = &x;
        if (!b) { logf("unknown engine build %x: using the testbed RVAs", stamp); b = &BUILDS[0]; }
    }
    return *b;
}

static uint8_t *sbase() { return g_base[mod_index("server.dll")]; }
static void **vt(void *o) { return *(void ***)o; }

static bool split_eye(void *pPlayer, int slot, Vec3 *out, void **engine) {
    uint8_t *sb = sbase();
    int idx = ((EntIndexFn)(sb + 0x253a0))(pPlayer);
    void *e = *(void **)(sb + 0x7f7698); *engine = e;
    if (!e) return false;
    void *pSplit = ((SplitForEdictFn)vt(e)[0x1d4 / 4])(e, idx, slot);
    if (!pSplit) return false;
    void *unk = *(void **)((uint8_t *)pSplit + 0xc); if (!unk) return false;
    void *ent = ((GetBaseEntFn)vt(unk)[0x14 / 4])(unk); if (!ent) return false;
    if (!((BoolFn)vt(ent)[0x168 / 4])(ent)) return false;
    Vec3 tmp; *out = *((EyePosFn)vt(ent)[0x230 / 4])(ent, &tmp);
    return true;
}

static int split_cap() { int n = ((GetMaxFn)(sbase() + bld().srv_getmax))(); return n > 4 ? 4 : n; }

// Argument order follows the M8 trampoline (`push esi; lea eax,[ebp-0x1044]; push eax; call`): first = pPVSInfo.
// (docs/phase2i-patchspec.md 7 lists (pPlayer, pPVSInfo); the trampoline bytes are authoritative.)
// Diagnostics (P1.2): about once a second, log the server-side eye position and entity index of the main player
// and of each split player (slots 1..cap-1), so the input matrix and "3 distinct players" can be read from the log.
static void sample_positions(void *pPlayer) {
    static DWORD last; DWORD now = GetTickCount();
    if (now - last < 1000) return;
    last = now;
    char line[512]; int n = snprintf(line, sizeof line, "POS");
    Vec3 tmp, *ep = ((EyePosFn)vt(pPlayer)[0x230 / 4])(pPlayer, &tmp);
    n += snprintf(line + n, sizeof line - n, " s0 ent %d %.1f %.1f %.1f", ((EntIndexFn)(sbase() + 0x253a0))(pPlayer), ep->x, ep->y, ep->z);
    for (int slot = 1; slot < split_cap() && n < (int)sizeof line - 80; ++slot) {
        Vec3 v; void *e;
        if (!split_eye(pPlayer, slot, &v, &e)) { n += snprintf(line + n, sizeof line - n, " s%d none", slot); continue; }
        n += snprintf(line + n, sizeof line - n, " s%d %.1f %.1f %.1f", slot, v.x, v.y, v.z);
    }
    logf("%s", line);
}

extern "C" __declspec(dllexport) void __cdecl helper_sv_setupvis(void *pPVSInfo, void *pPlayer) {
    volatile Status &s = g_l4d2_4p_status;
    s.sv_calls++;
    if (pPlayer) sample_positions(pPlayer);
    for (int slot = 2; slot < split_cap(); ++slot) {
        Vec3 v; void *e;
        if (!pPlayer || !split_eye(pPlayer, slot, &v, &e)) continue;
        s.sv_found2++;
        ((AddPVSFn)(sbase() + bld().srv_addpvs))(pPVSInfo, *(int *)((uint8_t *)pPVSInfo + 0xc), &v);
        s.sv_added2++;
    }
}

extern "C" __declspec(dllexport) void __cdecl helper_vf345(void *pThis) {
    volatile Status &s = g_l4d2_4p_status;
    s.v345_calls++;
    for (int slot = 2; slot < split_cap(); ++slot) {
        Vec3 v; void *e;
        if (!pThis || !split_eye(pThis, slot, &v, &e)) continue;
        s.v345_found2++;
        ((AddOriginFn)vt(e)[0xf0 / 4])(e, &v);
        s.v345_added2++;
    }
}

// ---------------------------------------------------------------- active-slot tripwire (engine.dll)
// The engine's CSplitScreen::SetActiveSplitScreenPlayerSlot (vtable 0x103673bc + 0x18 -> 0x10082ff0) silently clamps a
// slot >= max split players ([0x1042ffc4], set once at 0x10122400) to max-1. A loop widened past the cap would then
// run as the last real player (aliasing, docs/phase2l-p11-hud-regression.md). The spec replaces that vtable dword with
// this helper, so every caller (IVEngineClient vf 0x1fc, the client guard 0x100a97d0, engine-internal) goes through it.
// slot >= max: log + terminate 0xDEAD4005. Negative slots (the engine maps them to 0; not aliasing) are only counted.
static const uint32_t ENG_MAX_RVA = 0x42ffc4, ENG_SETSLOT_RVA = 0x82ff0, ENG_VT_SLOT_RVA = 0x3673d4;
typedef int(__thiscall *SetSlotFn)(void *, int);
static SRWLOCK g_cli_lock = SRWLOCK_INIT;               // sampler thread vs client.dll unload
static uint8_t *g_eng, *g_cli;                         // engine/client base, set in on_module (no lookup per call)
static const uint32_t CLI_GUARD_LO = 0xa97d0, CLI_GUARD_HI = 0xa9930;   // ACTIVE_SPLITSCREEN_PLAYER_GUARD ctor/dtor
static uint32_t g_pairs[2048];                           // open addressing, key = caller | slot (caller is 4-aligned? no: slot in low byte below)

// Remember (caller, slot) the first time it is seen and log it (diagnostics: which per-player paths run for slot 2).
static void note_pair(uint32_t caller, int slot) {
    uint32_t key = (caller << 2) ^ (uint32_t)(slot & 3) ^ 0x80000000u;   // never 0
    uint32_t h = (key * 2654435761u) >> 21;                            // 11 bits
    for (uint32_t i = 0; i < 2048; ++i) {
        uint32_t &k = g_pairs[(h + i) & 2047];
        if (k == key) return;
        if (!k) {
            k = key; g_l4d2_4p_status.slot_pairs++;
            uint32_t cb = (uint32_t)(uintptr_t)g_cli, eb = (uint32_t)(uintptr_t)g_eng;
            if (cb && caller - cb < 0x1000000) logf("SLOTCALL slot %d client+%x", slot, caller - cb);
            else if (eb && caller - eb < 0x1000000) logf("SLOTCALL slot %d engine+%x", slot, caller - eb);
            else logf("SLOTCALL slot %d %08x", slot, caller);
            return;
        }
    }
}

// __fastcall with an unused edx == __thiscall for the caller (this in ecx, callee pops the one stack argument).
static void lobby_register(); static void idle_register(); static void pads34_bind();
static void lobby_guard_settings();
static uint32_t g_lobby_guard_tick;                          // nonzero once a local co-op lobby opened
extern "C" __declspec(dllexport) int __fastcall helper_set_active_slot(void *self, void *, int slot) {
    volatile Status &s = g_l4d2_4p_status;
    lobby_register(); idle_register(); pads34_bind();                                                  // FINAL: once, after the cvar accessor exists
    if (g_lobby_guard_tick && !(++g_lobby_guard_tick & 63)) lobby_guard_settings();   // ~every 64th call
    int max = *(volatile int *)(g_eng + ENG_MAX_RVA);
    if (!s.slot_calls++) s.slot_first_ms = GetTickCount() - g_t0;
    if ((uint32_t)max != s.slot_max_last) {                         // init ordering evidence (engine 0x10122400 writes it)
        uint32_t k = s.slot_max_changes++;
        if (k < 4) { s.slot_max_change_ms[k] = GetTickCount() - g_t0; s.slot_max_change_val[k] = (uint32_t)max; }
        s.slot_max_last = (uint32_t)max;
        logf("SetActiveSplitScreenPlayerSlot: engine max now %d (call %u)", max, s.slot_calls);
    }
    if (slot >= max) {
        uint32_t caller = (uint32_t)(uintptr_t)__builtin_return_address(0);
        s.slot_trap_slot = (uint32_t)slot; s.slot_trap_max = (uint32_t)max; s.slot_trap_caller = caller;
        s.trap_code = 0xDEAD4005; s.trap_eip = caller;
        uint8_t *cb = g_cli;
        uint32_t crva = cb && caller - (uint32_t)(uintptr_t)cb < 0x1000000 ? caller - (uint32_t)(uintptr_t)cb : 0;
        logf("TRIPWIRE SetActiveSplitScreenPlayerSlot(%d) with max %d (the engine would run it as slot %d) caller %08x client rva %x",
             slot, max, max - 1, caller, crva);
        die(0xDEAD4005, "tripwire");
    }
    if (slot < 0) s.slot_neg_calls++;
    if (g_l4d2_4p_status.cap > 2 && slot >= 1) {               // P1.2 diagnostics: slots 1 and 2 only (slot 0 is everywhere)
        uint32_t caller = (uint32_t)(uintptr_t)__builtin_return_address(0), cb = (uint32_t)(uintptr_t)g_cli;
        if (cb && caller - cb >= CLI_GUARD_LO && caller - cb < CLI_GUARD_HI) {
            // through the guard: the IVEngineClient stub 0x1005e080 restored ebp before `jmp eax`, so the saved ebp in
            // our frame is the guard's frame and [guard ebp + 4] is the guard's own return address
            uint32_t *fp = (uint32_t *)__builtin_frame_address(0), *gfp = (uint32_t *)(uintptr_t)fp[0];
            if (gfp && !IsBadReadPtr(gfp, 8)) caller = gfp[1];
        }
        note_pair(caller, slot);
    }
    return ((SetSlotFn)(g_eng + ENG_SETSLOT_RVA))(self, slot);
}

// ---------------------------------------------------------------- HUD conditions per view (client.dll, P1.2+)
// CHudTeamDisplay is positioned in FULL-SCREEN coordinates and every view draws it clipped to its own rect (p4_menu20/21
// screenshots: stock horizontal c-59 = across the split; single-player r73 = only inside the bottom view). So each
// view needs its own position: the spec sends HudLayout.res's condition builder (0x101e1680, at its ss_verticalsplit
// step 0x101e1724; esi = the conditions KeyValues, if_split_screen_active already added) here. With 2+ views this adds
// if_split_screen_top/bottom (rect y == 0) and, when another view shares the row, if_split_screen_left/right, through
// the builder's own AddCondition 0x101e0e90, and returns 1 (the trampoline then loads the .res with those). The addon's
// scripts/hudlayout.res positions CHudTeamDisplay per condition. 1 view / bad slot: returns 0 = stock code.
static const uint32_t CLI_RECTS_RVA = 0x7a2020, CLI_RECT_VALID_RVA = 0x7a2184, CLI_ENGINECLIENT_RVA = 0x735e3c;
extern "C" __declspec(dllexport) int __cdecl helper_hudcond(void *conds) {
    if (!g_cli || !conds) return 0;
    uint32_t valid = *(volatile uint32_t *)(g_cli + CLI_RECT_VALID_RVA) & 0xf;
    if (!(valid & (valid - 1))) return 0;                              // fewer than 2 views: stock
    void *ec = *(void **)(g_cli + CLI_ENGINECLIENT_RVA);
    int slot = ec ? ((int(__thiscall *)(void *))vt(ec)[0x1f8 / 4])(ec) : -1;   // GetActiveSplitScreenPlayerSlot
    if (slot < 0 || slot > 3 || !(valid >> slot & 1)) return 0;
    const int *r = (const int *)(g_cli + CLI_RECTS_RVA), *me = r + slot * 5;   // x, y, w, h, (pad); stride 0x14
    auto add = (void(__cdecl *)(void *, const char *))(g_cli + bld().cli_hud_addcond);
    add(conds, me[1] == 0 ? "if_split_screen_top" : "if_split_screen_bottom");
    for (int k = 0; k < 4; ++k)
        if (k != slot && (valid >> k & 1) && r[k * 5 + 1] == me[1]) {   // another view on the same row
            add(conds, me[0] < r[k * 5] ? "if_split_screen_left" : "if_split_screen_right");
            add(conds, me[1] == 0 ? "if_split_screen_qtop" : "if_split_screen_qbottom");   // strip above the own-health panel
            break;
        }
    return 1;
}

// ---------------------------------------------------------------- pad join observer (engine.dll, FINAL, phase 3 step 1)
// The spec sends engine Key_Event's pad path (0x101a308a: slot = 0x101a2470(code)) here with the InputEvent_t
// (+0 type: 0 pressed, 1 released, 2 double; +8 code). Returns the stock slot: observe only, no remap yet.
// XInput pad k button n = 0x72 + 32k + n (LB 4, RB 5); Steam Input codes 0x132.. are logged to learn their layout.
static uint32_t g_pad_log;
extern "C" __declspec(dllexport) uint32_t g_pad_avatar[4];        // index into AVATARS per pad (selftest reads it)
uint32_t g_pad_avatar[4];
static void lobby_sync();
static bool lobby_up();
static const char *const AVATARS[] = {"", "coach", "gambler", "mechanic", "producer"};   // "" = random
static const int NAVATARS = 5;
static bool avatar_taken(int idx, int except_pad);
static void log_windows(const char *when);
extern "C" __declspec(dllexport) uint32_t g_pad_joined;          // bit k = pad k joined (selftest --pad-test reads it)
uint32_t g_pad_joined;
// Start-menu owner lock (docs/phase5b-per-player-controls.md): the stock menu belongs to the player whose START opened
// it (gameui CGameUI::OnGameUIActivated 0x100872f0 stores the engine's active slot in 0x102046f8 only when the menu
// was not already up, flag bit 2 of the static CGameUI object 0x101fa118 +8; OnGameUIHidden 0x10086a10 clears both).
// While it is up, pad events of every other player are swallowed, so only the owner moves through it and closes it.
// Returns the owner slot, or -1 when no menu is up or this is another gameui.dll build (no lock then).
// shortcut: pads only; the keyboard and mouse (player 1's) still reach the menu, block them if that becomes a problem.
static const uint32_t GUI_CGAMEUI_RVA = 0x1fa118, GUI_CGAMEUI_VT_RVA = 0x187a2c, GUI_ACTIVE_SLOT_RVA = 0x2046f8;
static int menu_owner() {
    static uint8_t *gui;
    if (!gui && !(gui = (uint8_t *)GetModuleHandleA("gameui.dll"))) return -1;
    if (*(uint32_t *)(gui + GUI_CGAMEUI_RVA) != (uint32_t)(uintptr_t)(gui + GUI_CGAMEUI_VT_RVA)) return -1;
    if (!(gui[GUI_CGAMEUI_RVA + 8] & 2)) return -1;
    int s = *(volatile int *)(gui + GUI_ACTIVE_SLOT_RVA);
    return s >= 0 && s <= 3 ? s : -1;
}

// One pad, two players (user report 2026-12-07, run p4_pad4): with Steam running, a pad that the game reads through
// the Steam Input API (key codes 0x132+, mapped to joystick k = controller k) is ALSO offered as a virtual XInput pad
// through Steam's hooks on XInput (entry bytes e9 = jmp to GameOverlayRenderer). The game polls XInput too, so the pad
// of player 2 came in a second time as XInput user 0 and steered player 1. Live test: XInput answering "not connected"
// stopped it and the Steam Input pads kept working. So: from the first Steam Input key code on, XInputGetState,
// XInputGetStateEx (ordinal 100) and XInputGetCapabilities return ERROR_DEVICE_NOT_CONNECTED (1167) in this process.
// A setup with only XInput pads never sends a Steam Input code and is not touched.
static bool write_code(uint8_t *dst, const uint8_t *src, uint32_t n);
static void xinput_block() {
    static bool done; if (done) return; done = true;
    int n = 0;
    static const wchar_t *const dlls[] = {L"xinput1_4.dll", L"xinput1_3.dll", L"xinput9_1_0.dll"};
    for (const wchar_t *dll : dlls) {
        HMODULE h = GetModuleHandleW(dll); if (!h) continue;
        struct { const char *name; uint16_t args; } fn[] = {{"XInputGetState", 2}, {(const char *)100, 2}, {"XInputGetCapabilities", 3}};
        for (auto &f : fn) {
            uint8_t *p = (uint8_t *)GetProcAddress(h, f.name); if (!p) continue;
            uint8_t stub[8] = {0xb8, 0x8f, 0x04, 0x00, 0x00, 0xc2, (uint8_t)(4 * f.args), 0x00};   // mov eax,1167; ret 4*args
            n += write_code(p, stub, 8);
        }
    }
    logf("XINPUT blocked for this process (Steam Input pad seen): %d entry points", n);
}

extern "C" __declspec(dllexport) int __cdecl helper_pad_slot(int code, const int *ev) {
    int slot = ((int(__cdecl *)(int))(g_eng + bld().eng_pad2slot))(code);
    bool down = ev[0] != 1;
    // Most Steam Input events arrive as joystick-mapped codes, not 0x132+, so also ask the game's Steam controller
    // interface how many controllers it has (client [0x106c49a4]+0x58, vf 0x18 fills a handle list, as 0x1013602a does).
    if (code >= 0x132 && code <= 0x2a1) xinput_block();
    else if (g_cli) {
        static DWORD last; DWORD now = GetTickCount();
        if (now - last > 500) {
            last = now;
            uint8_t *hub = *(uint8_t **)(g_cli + 0x6c49a4); void *sc = hub ? *(void **)(hub + 0x58) : nullptr;
            uint64_t handles[32];
            if (sc && ((int(__thiscall *)(void *, uint64_t *))vt(sc)[0x18 / 4])(sc, handles) > 0) xinput_block();
        }
    }
    if (down && g_pad_log < 400) { ++g_pad_log; logf("PADEVT code %x slot %d type %d", code, slot, ev[0]); }
    // Local co-op lobby (user rule, p4_menu12): pad 0 + keyboard = host and drive the menu. While the lobby is up, every
    // event of pad 1..3 is swallowed (return -1: the trampoline skips the dispatch) and used here instead: any press
    // joins; once joined, B leaves and d-pad right/left cycles the survivor. Pad k always plays on screen k (no remap).
    int pad = slot;
    if (pad == 0 && lobby_up()) { lobby_guard_settings(); if (down && code == 0x73) log_windows("host B"); }
    if (!lobby_up() && slot >= 0 && slot <= 3) {
        int owner = menu_owner();
        if (owner >= 0 && owner != slot) {
            if (down && g_pad_log < 400) { ++g_pad_log; logf("MENULOCK pad %d dropped (menu owner %d, code %x)", slot, owner, code); }
            return -1;
        }
    }
    if (pad < 1 || pad > 3 || !lobby_up()) return slot;
    if (!down || ev[0] == 2) return -1;                                // releases and double-click repeats: swallow only
    int n = code - 0x72 - 32 * pad;                                    // XInput button n of this pad (B = 1)
    int pov = code - 0xf2 - 4 * pad;                                   // d-pad: 0 up, 1 right, 2 down, 3 left
    int ax = code - 0x102 - 12 * pad;                                  // left stick X as buttons: 0 = +X, 1 = -X
    if (ax == 0 || ax == 1) pov = ax ? 3 : 1;                          // (the user's pad 2 has no d-pad codes, p4_menu14)
    if (!(g_pad_joined >> pad & 1)) {
        g_pad_joined |= 1u << pad;
        logf("PADJOIN pad %d JOIN (code %x, joined mask %x)", pad, code, g_pad_joined);
    } else if (n == 1) {
        g_pad_joined &= ~(1u << pad);
        logf("PADJOIN pad %d LEAVE (joined mask %x)", pad, g_pad_joined);
    } else if (pov == 1 || pov == 3) {
        static DWORD last[4];                                          // stick buttons arrive in bursts: one step per 300 ms
        DWORD now = GetTickCount();
        if (now - last[pad] < 300) return -1;
        last[pad] = now;
        int step = pov == 1 ? 1 : NAVATARS - 1, a = (int)g_pad_avatar[pad];
        for (int i = 0; i < NAVATARS; ++i) { a = (a + step) % NAVATARS; if (!avatar_taken(a, pad)) break; }   // skip taken
        g_pad_avatar[pad] = (uint32_t)a;
        logf("PADJOIN pad %d avatar %s", pad, AVATARS[g_pad_avatar[pad]][0] ? AVATARS[g_pad_avatar[pad]] : "random");
    } else return -1;
    lobby_sync();
    return -1;
}

// ---------------------------------------------------------------- local co-op lobby probe (FINAL, phase 3)
// Console command `l4d2_4p_lobby` (FCVAR_RELEASE, so the menu's `#` can run it). A `lan` session needs Steam online
// (p4_menu8: CSysSessionHost CreateSession error 3), so: create an OFFLINE session for mode localcoop the way gameui
// does (0x10068784..0x100687ff: kv = KeyValues::FromString("Settings", text) 0x100c2640, framework vf+0x30
// CreateSession(kv), kv deleteThis 0x100c2000). The offline init (matchmaking 0x100253e0) forces Members to one
// local player and gameui then opens the settings screen (type 0xb; type 9 = GameLobby only when numPlayers > 1,
// gameui 0x1000de58). So afterwards set Members to N local players in the session's own settings (session vf+4;
// offline, nothing syncs) and open window 9 like gameui 0x1000df4a: 0x1000a690(panel, 0); 0x1000ac00(panel, &type,
// 0, 1, settings); panel = [gameui 0x101ffb10]. Probe: N = 2 fixed; joins come later.
// The command object is built by engine's own ConCommand ctor (0x10282ab0); once the cvar accessor is set
// ([0x106dd984]) the ctor registers it (vf+0x2c), so it is created lazily from the first active-slot call.
static const uint32_t ENG_CVAR_ACCESSOR_RVA = 0x6dd984;
static const uint32_t GUI_KV_FROMSTRING_RVA = 0xc2640, GUI_KV_DELETE_RVA = 0xc2000, GUI_KV_SETSTRING_RVA = 0xc1be0,
                      GUI_CLOSEWINDOWS_RVA = 0xa690, GUI_OPENWINDOW_RVA = 0xac00, GUI_PANEL_RVA = 0x1ffb10;
static const uint32_t GUI_KV_FINDKEY_RVA = 0xc16d0, GUI_KV_SETUINT64_RVA = 0xc1d00, GUI_HANDLE_GET_RVA = 0xcc440,
                      GUI_WINDOWS_OFF = 0x1a8, GUI_LOBBY_ADD_RVA = 0x4eee0, GUI_LOBBY_REMOVE_RVA = 0x4ed00,
                      GUI_LOBBY_REDRAW1_RVA = 0x4dc90, GUI_LOBBY_REDRAW2_RVA = 0x4e020, GUI_LOBBY_REDRAW3_RVA = 0x4b670,
                      ENG_SSMAP_COUNT_RVA = 0x6734a8;
static const uint32_t LOBBY_XUID_LO = 0x4c344400, LOBBY_XUID_HI = 0x00000001;   // made-up local xuids, + pad
static uint8_t *g_gui, *g_mm; static void *g_fw; static uint32_t g_lobby_shown;
static const uint32_t GUI_KV_GETU64_RVA = 0xc1920, GUI_KV_GETSTR_RVA = 0xc2e10;
static void hook_session(void *sess);
static void log_windows(const char *when);
static uint32_t g_lobby_cmd[16]; static bool g_lobby_cmd_done;
// `l4d2_4p_lobby [mode]`: the Local Co-op menu passes the game mode (branch localcoop-modes). Only 4-player modes whose
// base is coop, realism or survival; no argument or any other value = localcoop. The callback gets const CCommand &
// (engine ctor 0x10282ab0 sets m_bUsingNewCommandCallback, `or byte [esi+0x20],2`). CCommand: argc +0, argv0 size +4,
// ArgSBuffer[512] +8, ArgvBuffer[512] +0x208, ppArgv[64] +0x408; argv[1] must point into ArgvBuffer.
static const char *const LOBBY_MODES[] = {"localcoop", "realism", "survival", "mutation2", "mutation3", "mutation4",
    "mutation5", "mutation7", "mutation8", "mutation9", "mutation10", "mutation14", "mutation16", "mutation20",
    "community2", "community4", "community5"};
static const char *lobby_mode(const void *cmd) {
    const uint8_t *c = (const uint8_t *)cmd;
    if (!c || *(const int *)c < 2 || *(const int *)c > 64) return LOBBY_MODES[0];
    const char *a = *(const char *const *)(c + 0x408 + 4);
    if (a < (const char *)c + 0x208 || a >= (const char *)c + 0x408) { logf("LOBBY mode argument not in CCommand buffer"); return LOBBY_MODES[0]; }
    for (const char *m : LOBBY_MODES) if (!strcmp(a, m)) return m;
    logf("LOBBY mode '%.32s' not allowed, using localcoop", a);
    return LOBBY_MODES[0];
}
static void __cdecl lobby_cmd(const void *cmd) {
    const char *mode = lobby_mode(cmd);
    char settings[256];
    snprintf(settings, sizeof settings, " System {  network offline  }  Game {  mode %s  campaign L4D2C1  chapter #int#1"
             "  difficulty normal  }  Options {  action create  } ", mode);
    uint8_t *gui = (uint8_t *)GetModuleHandleW(L"gameui.dll");
    HMODULE mm = GetModuleHandleW(L"matchmaking.dll");
    // gameui is not a verified module: check every function we call (testbed build 2.2.4.3; prefixes stop at relocs)
    static const struct { uint32_t rva, n; const char *b; } chk[] = {
        {0xc2640, 10, "\x55\x8b\xec\x81\xec\x1c\x02\x00\x00\xa1"},
        {0xc2000, 16, "\x56\x8b\xf1\x85\xf6\x74\x31\xe8\x14\xe5\xff\xff\x8b\x4e\x14\x85"},
        {0xc1be0, 16, "\x55\x8b\xec\x8b\x45\x08\x56\x6a\x01\x50\xe8\xe1\xfa\xff\xff\x8b"},
        {0xa690, 16, "\x55\x8b\xec\x83\xec\x0c\x53\x8b\xd9\x8a\x83\xa1\x02\x00\x00\xc6"},
        {0xac00, 16, "\x55\x8b\xec\x83\xec\x0c\x53\x8b\x5d\x08\x8b\x03\x56\x8b\xf1\x57"},
        {0x4eee0, 16, "\x55\x8b\xec\x83\xec\x10\x56\x8b\xf1\x8b\x4d\x08\x89\x75\xf8\x85"},
        {0x4ed00, 16, "\x55\x8b\xec\x83\xec\x0c\x53\x8b\x5d\x08\x8b\xc3\x0b\x45\x0c\x56"},
        {0xc16d0, 10, "\x55\x8b\xec\x81\xec\x10\x01\x00\x00\xa1"},
        {0xc1d00, 16, "\x55\x8b\xec\x8b\x45\x08\x56\x6a\x01\x50\xe8\xc1\xf9\xff\xff\x8b"},
        {0xcc440, 10, "\x8b\x01\x56\x83\xf8\xff\x74\x33\x8b\x0d"},
        {0x4dc90, 10, "\x55\x8b\xec\x81\xec\x38\x02\x00\x00\xa1"},
        {0x4e020, 10, "\x55\x8b\xec\x81\xec\x48\x02\x00\x00\xa1"},
        {0x4b670, 11, "\x55\x8b\xec\x51\x53\x56\x57\x33\xdb\x53\x68"},
        {0xc1920, 16, "\x55\x8b\xec\x8b\x45\x08\x56\x33\xf6\x56\x50\xe8\xa0\xfd\xff\xff"},
        {0xc2e10, 10, "\x55\x8b\xec\x81\xec\x44\x02\x00\x00\xa1"}};
    const struct { uint32_t rva, n; const char *b; } chk_mm[] = {             // matchmaking.dll
        {bld().mm_kv_getname, 16, "\x56\x8b\xf1\x85\xf6\x74\x1b\x8b\x46\x14\x85\xc0\x75\x06\xff\x15"},
        {bld().mm_offline_cmd, 10, "\x55\x8b\xec\x81\xec\x30\x01\x00\x00\xa1"}};
    bool ok = gui && mm;
    for (auto &c : chk) if (ok && memcmp(gui + c.rva, c.b, c.n)) { logf("LOBBY gameui bytes differ at %x", c.rva); ok = false; }
    for (auto &c : chk_mm) if (ok && memcmp((uint8_t *)mm + c.rva, c.b, c.n)) { logf("LOBBY matchmaking bytes differ at %x", c.rva); ok = false; }
    if (ok && *(uint32_t *)((uint8_t *)mm + bld().mm_sess_vt + 12) != (uint32_t)(uintptr_t)((uint8_t *)mm + bld().mm_offline_cmd)) { logf("LOBBY offline vtable +0xc unexpected"); ok = false; }
    if (!ok) { logf("LOBBY refused: gameui %p matchmaking %p", (void *)gui, (void *)mm); return; }
    auto ci = (void *(__cdecl *)(const char *, int *))GetProcAddress(mm, "CreateInterface");
    void *fw = ci ? ci("MATCHFRAMEWORK_001", nullptr) : nullptr;
    if (!fw) { logf("LOBBY refused: no MATCHFRAMEWORK_001"); return; }
    void *kv = ((void *(__cdecl *)(const char *, const char *, const char **))(gui + GUI_KV_FROMSTRING_RVA))("Settings", settings, nullptr);
    if (!kv) { logf("LOBBY refused: settings did not parse"); return; }
    logf("LOBBY CreateSession(network offline, mode %s) framework %p", mode, fw);
    ((void(__thiscall *)(void *, void *))vt(fw)[0x30 / 4])(fw, kv);
    ((void(__thiscall *)(void *))(gui + GUI_KV_DELETE_RVA))(kv);
    void *sess = ((void *(__thiscall *)(void *))vt(fw)[0x24 / 4])(fw);   // GetMatchSession (gameui uses vf+0x24)
    void *set = sess ? ((void *(__thiscall *)(void *))vt(sess)[4 / 4])(sess) : nullptr;   // GetSessionSettings
    void *panel = *(void **)(gui + GUI_PANEL_RVA);
    logf("LOBBY after CreateSession: session %p settings %p panel %p", sess, set, panel);
    if (!set || !panel) return;
    auto setstr = (void(__thiscall *)(void *, const char *, const char *))(gui + GUI_KV_SETSTRING_RVA);
    setstr(set, "Members/numSlots", "4");                              // 4 rows: host + 3 "Player Slot Available"
    g_gui = gui; g_fw = fw; g_mm = (uint8_t *)mm; g_pad_joined = 0; g_lobby_shown = 0;   // new lobby: host only
    memset(g_pad_avatar, 0, sizeof g_pad_avatar);
    g_lobby_guard_tick = 1;
    hook_session(sess);
    ((void(__thiscall *)(void *, int))(gui + GUI_CLOSEWINDOWS_RVA))(panel, 0);
    int type = 9;                                                      // WT_GAMELOBBY
    void *win = ((void *(__thiscall *)(void *, const int *, void *, int, void *))(gui + GUI_OPENWINDOW_RVA))(panel, &type, nullptr, 1, set);
    logf("LOBBY OpenWindow(9 GameLobby) -> %p", win);
    lobby_sync();
}

// The open lobby window (panel's window handle for type 9, gameui 0x100cc440) or null, and the session settings.
static void *lobby_window() {
    void *panel = g_gui ? *(void **)(g_gui + GUI_PANEL_RVA) : nullptr;
    return panel ? ((void *(__thiscall *)(void *))(g_gui + GUI_HANDLE_GET_RVA))((uint8_t *)panel + GUI_WINDOWS_OFF + 9 * 4) : nullptr;
}
static void *lobby_settings() {
    void *sess = g_fw ? ((void *(__thiscall *)(void *))vt(g_fw)[0x24 / 4])(g_fw) : nullptr;
    return sess ? ((void *(__thiscall *)(void *))vt(sess)[4 / 4])(sess) : nullptr;
}
#ifdef L4D2_4P_SELFTEST_BUILD
extern "C" __declspec(dllexport) int g_test_lobby_up;                 // selftest --pad-test: pretend the lobby is up
int g_test_lobby_up;
static bool lobby_up() { return g_test_lobby_up != 0; }
#else
static bool lobby_up() { return g_gui && g_fw && lobby_window(); }
#endif

// Guest pad k (1..3) joins/leaves lobby row "Player k+1" (gameui lobby event handler 0x10050e38: OnPlayerUpdated ->
// 0x1004eee0(lobby, playerKV), OnPlayerRemoved -> 0x1004ed00(lobby, xuid), then the redraws 0x1004dc90 / 0x1004e020 /
// 0x1004b670). Rows need a unique non-zero xuid (0x1004ef10); the row shows "name", "Game/avatar", "Game/ready" (row
// fill 0x1004cee0). Members/machine0 is rebuilt in pad order each time; the joined count also goes to the ss_map
// player-count carrier (sv_rcon_banpenalty m_nValue, engine 0x106734a8). Main thread only (Key_Event hook, console
// command, session Command).
static void lobby_sync() {
    uint8_t *gui = g_gui; if (!gui || !g_fw) return;
    void *lobby = lobby_window(), *set = lobby_settings();
    if (!lobby || !set) { logf("LOBBY sync skipped: lobby %p settings %p", lobby, set); return; }
    auto setstr = (void(__thiscall *)(void *, const char *, const char *))(gui + GUI_KV_SETSTRING_RVA);
    auto setu64 = (void(__thiscall *)(void *, const char *, uint32_t, uint32_t))(gui + GUI_KV_SETUINT64_RVA);
    auto findkey = (void *(__thiscall *)(void *, const char *, int))(gui + GUI_KV_FINDKEY_RVA);
    for (int pad = 1; pad < 4; ++pad)                                  // rows of pads that left
        if ((g_lobby_shown >> pad & 1) && !(g_pad_joined >> pad & 1))
            ((void(__thiscall *)(void *, uint32_t, uint32_t))(gui + GUI_LOBBY_REMOVE_RVA))(lobby, LOBBY_XUID_LO + pad, LOBBY_XUID_HI);
    int n = 1; char key[64], num[4], name[16];
    for (int pad = 1; pad < 4; ++pad) {
        if (!(g_pad_joined >> pad & 1)) continue;
        snprintf(key, sizeof key, "Members/machine0/player%d", n++);
        void *pk = findkey(set, key, 1); if (!pk) continue;
        snprintf(name, sizeof name, "Player %d", pad + 1);
        setu64(pk, "xuid", LOBBY_XUID_LO + pad, LOBBY_XUID_HI); setstr(pk, "name", name);
        setstr(pk, "Game/avatar", AVATARS[g_pad_avatar[pad]]);
        setstr(pk, "Game/ready", "");   // not "yes": ready guests trip the stock majority auto-start (p4_menu16)
        ((void(__thiscall *)(void *, void *))(gui + GUI_LOBBY_ADD_RVA))(lobby, pk);
    }
    if (n == 1) {                                                      // host only: keep a hidden player1 (xuid 0 is
        void *pk = findkey(set, "Members/machine0/player1", 1);        // skipped by 0x1004eee0), because gameui's ready
        if (pk) { setu64(pk, "xuid", 0, 0); setstr(pk, "name", ""); }  // handler 0x1000de58 swaps numPlayers <= 1 offline
    }                                                                  // to the settings screen (p4_menu10)
    snprintf(num, sizeof num, "%d", n > 1 ? n : 2);
    setstr(set, "Members/numPlayers", num); setstr(set, "Members/machine0/numPlayers", num);
    static const uint32_t redraw[3] = {GUI_LOBBY_REDRAW1_RVA, GUI_LOBBY_REDRAW2_RVA, GUI_LOBBY_REDRAW3_RVA};
    for (uint32_t r : redraw) ((void(__thiscall *)(void *))(gui + r))(lobby);
    *(volatile int *)(g_eng + ENG_SSMAP_COUNT_RVA) = n;
    g_lobby_shown = g_pad_joined;
    logf("LOBBY sync: joined mask %x, %d players (lobby %p)", g_pad_joined, n, lobby);
    log_windows("after sync");
}

// The offline session's Command (matchmaking vtable 0x10054e60 +0xc = 0x10025840) handles only "Start", so the lobby's
// Game::Avatar (Choose Character) and Game::Ready (Start The Game) were dropped (p4_menu9). Our session object gets a
// copied vtable (data only) whose Command handles those two and passes everything else on: Game::Avatar sets that
// player's Game/avatar and redraws its row; Game::Ready sets Game/ready, and the host's "yes" forwards "Start".
static void *g_sess_vt[9]; static void *g_sess_cmd_orig;
static void *player_by_xuid(void *set, uint32_t lo, uint32_t hi, int *idx) {
    auto findkey = (void *(__thiscall *)(void *, const char *, int))(g_gui + GUI_KV_FINDKEY_RVA);
    auto getu64 = (uint64_t(__thiscall *)(void *, const char *, uint32_t, uint32_t))(g_gui + GUI_KV_GETU64_RVA);
    char key[64];
    for (int i = 0; i < 4; ++i) {
        snprintf(key, sizeof key, "Members/machine0/player%d", i);
        void *pk = findkey(set, key, 0);
        if (pk && getu64(pk, "xuid", 0, 0) == ((uint64_t)hi << 32 | lo)) { *idx = i; return pk; }
    }
    return nullptr;
}
// Diagnostic (p4_menu17: the session vanished in the lobby and gameui 0x1004f4e0 faulted on a null session): log who
// destroys our session. Framework CloseSession (matchmaking 0x1001bea0) calls session vf+0x14; the copied vtable logs
// the ebp return-address chain there, then calls the original.
static void *g_sess_destroy_orig;
static void log_callers(const char *what) {
    char line[512]; int n = snprintf(line, sizeof line, "%s callers:", what);
    uint32_t *fp = (uint32_t *)__builtin_frame_address(0);
    for (int i = 0; i < 10 && fp && !IsBadReadPtr(fp, 8) && n < (int)sizeof line - 48; ++i) {
        void *ret = (void *)(uintptr_t)fp[1]; HMODULE h = nullptr; wchar_t path[MAX_PATH] = L"?";
        if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCWSTR)ret, &h) && h)
            GetModuleFileNameW(h, path, MAX_PATH);
        const wchar_t *b = wcsrchr(path, L'\\'); b = b ? b + 1 : path;
        n += snprintf(line + n, sizeof line - n, " %ls+%x", b, (unsigned)((uint8_t *)ret - (uint8_t *)h));
        uint32_t *next = (uint32_t *)(uintptr_t)fp[0]; if (next <= fp) break; fp = next;
    }
    logf("%s", line);
}
// p4_menu17/18 crash: a GameSettings window (L4D360UI::GameSettings, vtable gameui 0x10174604) open beside our lobby
// had its "I own the offline session" flag (+0x2f4, set 0x100544df) set; its close (vf+0x3ac, 0x100536a3) and its B
// path (0x10054ac8) then call CloseSession, so the lobby's next command dereferenced a null session (0x1004f4e0).
// While our lobby is up the session belongs to the lobby: clear that flag on every GameSettings window.
static const uint32_t GUI_GAMESETTINGS_VT_RVA = 0x174604, GUI_GAMESETTINGS_OWNS_OFF = 0x2f4;
static void lobby_guard_settings() {
    void *panel = g_gui ? *(void **)(g_gui + GUI_PANEL_RVA) : nullptr; if (!panel || !lobby_window()) return;
    for (int t = 0; t < 0x30; ++t) {
        uint8_t *w = (uint8_t *)((void *(__thiscall *)(void *))(g_gui + GUI_HANDLE_GET_RVA))((uint8_t *)panel + GUI_WINDOWS_OFF + t * 4);
        if (w && *(uint8_t **)w == g_gui + GUI_GAMESETTINGS_VT_RVA && w[GUI_GAMESETTINGS_OWNS_OFF]) {
            w[GUI_GAMESETTINGS_OWNS_OFF] = 0;
            logf("LOBBY GameSettings window %x=%p no longer owns the session", t, (void *)w);
        }
    }
}

// Which gameui windows exist (panel window handles, types 0..0x2f): which window's Back closed the session (p4_menu18).
static void log_windows(const char *when) {
    lobby_guard_settings();
    void *panel = g_gui ? *(void **)(g_gui + GUI_PANEL_RVA) : nullptr; if (!panel) return;
    char line[512]; int n = snprintf(line, sizeof line, "LOBBY windows %s:", when);
    for (int t = 0; t < 0x30 && n < (int)sizeof line - 24; ++t) {
        void *w = ((void *(__thiscall *)(void *))(g_gui + GUI_HANDLE_GET_RVA))((uint8_t *)panel + GUI_WINDOWS_OFF + t * 4);
        if (w) n += snprintf(line + n, sizeof line - n, " %x=%p", t, w);
    }
    logf("%s", line);
}
static void __fastcall sess_destroy(void *sess, void *) {
    log_windows("at session destroy");
    log_callers("LOBBY session destroyed");
    ((void(__thiscall *)(void *))g_sess_destroy_orig)(sess);
}

// One survivor per player ("" = random may repeat). host = player0's Game/avatar in the session settings.
static const char *host_avatar() {
    void *set = lobby_settings(); if (!set || !g_gui) return "";
    void *pk = ((void *(__thiscall *)(void *, const char *, int))(g_gui + GUI_KV_FINDKEY_RVA))(set, "Members/machine0/player0", 0);
    return pk ? ((const char *(__thiscall *)(void *, const char *, const char *))(g_gui + GUI_KV_GETSTR_RVA))(pk, "Game/avatar", "") : "";
}
static bool avatar_taken(int idx, int except_pad) {
    if (!idx) return false;
    for (int p = 1; p < 4; ++p) if (p != except_pad && (g_pad_joined >> p & 1) && (int)g_pad_avatar[p] == idx) return true;
    return !strcmp(host_avatar(), AVATARS[idx]);
}

static void __fastcall sess_command(void *sess, void *, void *kv) {
    auto orig = (void(__thiscall *)(void *, void *))g_sess_cmd_orig;
    const char *name = kv ? ((const char *(__thiscall *)(void *))(g_mm + bld().mm_kv_getname))(kv) : nullptr;
    logf("LOBBY session Command %s", name ? name : "(null)");
    log_windows("at session Command");
    bool avatar = name && !strcmp(name, "Game::Avatar"), ready = name && !strcmp(name, "Game::Ready");
    void *set = (avatar || ready) ? lobby_settings() : nullptr;
    if (!set) { orig(sess, kv); return; }
    uint64_t x = ((uint64_t(__thiscall *)(void *, const char *, uint32_t, uint32_t))(g_gui + GUI_KV_GETU64_RVA))(kv, "xuid", 0, 0);
    auto getstr = (const char *(__thiscall *)(void *, const char *, const char *))(g_gui + GUI_KV_GETSTR_RVA);
    auto setstr = (void(__thiscall *)(void *, const char *, const char *))(g_gui + GUI_KV_SETSTRING_RVA);
    const char *val = getstr(kv, avatar ? "avatar" : "ready", "");
    int idx = -1; void *pk = player_by_xuid(set, (uint32_t)x, (uint32_t)(x >> 32), &idx);
    logf("LOBBY session %s xuid %08x%08x %s -> player%d", name, (uint32_t)(x >> 32), (uint32_t)x, val, idx);
    if (!pk) return;
    setstr(pk, avatar ? "Game/avatar" : "Game/ready", val);
    if (void *lobby = lobby_window()) ((void(__thiscall *)(void *, void *))(g_gui + GUI_LOBBY_ADD_RVA))(lobby, pk);
    if (avatar && idx == 0 && val[0]) {                                // host took a guest's survivor: guest -> random
        bool bumped = false;
        for (int p = 1; p < 4; ++p)
            if ((g_pad_joined >> p & 1) && g_pad_avatar[p] && !strcmp(AVATARS[g_pad_avatar[p]], val)) {
                g_pad_avatar[p] = 0; bumped = true; logf("PADJOIN pad %d avatar random (host took %s)", p, val);
            }
        if (bumped) lobby_sync();
    }
    if (ready && idx == 0 && !strcmp(val, "yes")) {                   // host ready: start (guests are never marked ready)
        void *start = ((void *(__cdecl *)(const char *, const char *, const char **))(g_gui + GUI_KV_FROMSTRING_RVA))("Start", " run host ", nullptr);
        logf("LOBBY host ready: forwarding Start (%d players)", *(volatile int *)(g_eng + ENG_SSMAP_COUNT_RVA));
        if (start) { orig(sess, start); ((void(__thiscall *)(void *))(g_gui + GUI_KV_DELETE_RVA))(start); }
    }
}
static void hook_session(void *sess) {
    void **vtab = sess ? *(void ***)sess : nullptr;
    if (!g_mm || vtab != (void **)(g_mm + bld().mm_sess_vt)) { logf("LOBBY session vtable %p not the offline one: Command not hooked", (void *)vtab); return; }
    memcpy(g_sess_vt, vtab - 1, sizeof g_sess_vt);                     // [-1] = RTTI locator, then 8 entries
    g_sess_cmd_orig = g_sess_vt[1 + 3]; g_sess_vt[1 + 3] = (void *)&sess_command;
    g_sess_destroy_orig = g_sess_vt[1 + 5]; g_sess_vt[1 + 5] = (void *)&sess_destroy;   // vf+0x14 (CloseSession)
    *(void ***)sess = g_sess_vt + 1;
    logf("LOBBY session %p: Command hooked (orig %p)", sess, g_sess_cmd_orig);
}
static void lobby_register() {
    if (g_lobby_cmd_done || g_l4d2_4p_status.stage != 14 || !*(volatile uint32_t *)(g_eng + ENG_CVAR_ACCESSOR_RVA)) return;
    g_lobby_cmd_done = true;
    ((void *(__thiscall *)(void *, const char *, void *, const char *, int, void *))(g_eng + bld().eng_concmd_ctor))(
        g_lobby_cmd, "l4d2_4p_lobby", (void *)&lobby_cmd, "Local co-op lobby: l4d2_4p_lobby [mode], default localcoop.", 0xa0000, nullptr);
    logf("LOBBY command l4d2_4p_lobby registered");
}

// ---------------------------------------------------------------- Take a Break for the menu's player (gameui.dll, FINAL)
// The in-game menu's GoIdle (gameui 0x1005eedb) sends plain `go_away_from_keyboard`; in split screen it does not
// reach the player who used the menu (run p4_startmenu2: player 3's menu idled player 1, player 2's idled nobody),
// while `cmdN go_away_from_keyboard` idles exactly player N. So the pushed command string (0x1005ef10) is pointed at
// our command, which re-sends it with the prefix of the menu's last active user (panel +0x284, the pad that
// clicked; it survives gameui_hide, unlike the owner slot). gameui.dll loads after the lobby command is registered,
// so this runs lazily. Other gameui.dll build: bytes differ, nothing is changed.
static uint32_t g_idle_cmd[16]; static bool g_idle_done; static const char g_idle_name[] = "l4d2_4p_idle";
static const uint32_t GUI_GOIDLE_PUSH_RVA = 0x5ef10, GUI_GOIDLE_STR_RVA = 0x164714, GUI_LASTUSER_OFF = 0x284;
static bool write_code(uint8_t *dst, const uint8_t *src, uint32_t n);
static void __cdecl idle_cmd(const void *) {
    uint8_t *gui = (uint8_t *)GetModuleHandleA("gameui.dll"); int u = 0;
    if (gui) { uint8_t *panel = *(uint8_t **)(gui + GUI_PANEL_RVA); if (panel) u = *(int *)(panel + GUI_LASTUSER_OFF); }
    if (u < 0 || u > 3) u = 0;
    void *ec = g_cli ? *(void **)(g_cli + CLI_ENGINECLIENT_RVA) : nullptr;
    if (!ec) return;
    char b[40]; snprintf(b, sizeof b, "cmd%d go_away_from_keyboard", u + 1);
    ((void(__thiscall *)(void *, const char *))vt(ec)[0x1ac / 4])(ec, b);   // ClientCmd_Unrestricted
    logf("IDLE %s", b);
}
// Keyboard/Mouse options page for guests (user request 2026-12-07): players 2-4 are always on pads, so when the page
// opens for a slot > 0 the mouse, key-binding, console and gamepad-enable rows are greyed out (the page's own
// SetControlEnabled(name, bool), vf 0x380, the call it uses for the gamepad rows at 0x10061547). Done by replacing the
// page's Activate (0x10060c10) in its vtable (0x10178f24) with a wrapper. `joystick` (gamepad enable) is one global
// setting, so a guest must not switch it off for everyone.
static const uint32_t GUI_KBM_ACTIVATE_RVA = 0x60c10, GUI_KBM_ACTIVATE_VT_RVA = 0x178f24;
static uint8_t *g_kbm_gui;
static void __fastcall kbm_activate(void *self, void *) {
    ((void(__thiscall *)(void *))(g_kbm_gui + GUI_KBM_ACTIVATE_RVA))(self);
    // The stock page greys the stick rows while `joystick` is 0. That cvar only gates the XInput stick-look; pads that
    // come through Steam Input read these settings anyway (client 0x101367xx), and `joystick 1` makes a pad that is
    // visible on both paths steer two players (run p4_pad3). So the rows are always usable, for every player.
    static const char *const pad_rows[] = {"SldGamepadHSensitivity", "SldGamepadVSensitivity", "DrpGamepadYInvert",
                                           "DrpGamepadSwapSticks", "DrpGamepadAutoAim", "DrpGamepadVibration"};
    for (const char *r : pad_rows) ((void(__thiscall *)(void *, const char *, bool))vt(self)[0x380 / 4])(self, r, true);
    int slot = *(volatile int *)(g_kbm_gui + GUI_ACTIVE_SLOT_RVA);
    if (slot < 1 || slot > 3) return;
    static const char *const rows[] = {"BtnEditBindings", "DrpMouseYInvert", "DrpMouseFilter", "SldMouseSensitivity", "DrpRawMouse",
                                       "DrpMouseAcceleration", "SldMouseAcceleration", "DrpDeveloperConsole", "DrpGamepadEnable"};
    for (const char *r : rows) ((void(__thiscall *)(void *, const char *, bool))vt(self)[0x380 / 4])(self, r, false);
}
// Done / Back button for guests (user report 2026-12-07): three option pages turn their "Back" command into
// OnKeyCodePressed(0x73), player 1's B button (gameui 0x10028d9b, 0x1002be75, 0x1006194e). The page ignores a key
// from a pad other than the last active user (0x10060872), so Done did nothing in a guest's menu. The 12-byte call
// sequence (mov vt; mov fn,[vt+0x1e4]; push 0x73; call) becomes `push esi; call kbm_back`, which sends the B code of
// the last active user (0x73 + 32 * user).
static void __stdcall kbm_back(void *page) {
    int u = 0; uint8_t *panel = *(uint8_t **)(g_kbm_gui + GUI_PANEL_RVA);
    if (panel) u = *(int *)(panel + GUI_LASTUSER_OFF);
    if (u < 0 || u > 3) u = 0;
    ((void(__thiscall *)(void *, int))vt(page)[0x1e4 / 4])(page, 0x73 + 32 * u);
}
static void kbm_back_patch(uint8_t *gui) {
    static const struct { uint32_t rva; uint8_t old[12]; } sites[] = {
        {0x28d9b, {0x8b, 0x06, 0x8b, 0x90, 0xe4, 0x01, 0x00, 0x00, 0x6a, 0x73, 0xff, 0xd2}},
        {0x2be75, {0x8b, 0x06, 0x8b, 0x90, 0xe4, 0x01, 0x00, 0x00, 0x6a, 0x73, 0xff, 0xd2}},
        {0x6194e, {0x8b, 0x16, 0x8b, 0x82, 0xe4, 0x01, 0x00, 0x00, 0x6a, 0x73, 0xff, 0xd0}}};
    for (auto &x : sites) if (memcmp(gui + x.rva, x.old, 12)) { logf("KBM Back site %x differs: Done left stock", x.rva); return; }
    int ok = 0;
    for (auto &x : sites) {
        uint8_t b[12] = {0x56, 0xe8, 0, 0, 0, 0, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90};
        uint32_t rel = (uint32_t)(uintptr_t)&kbm_back - (uint32_t)(uintptr_t)(gui + x.rva + 6); memcpy(b + 2, &rel, 4);
        ok += write_code(gui + x.rva, b, 12);
    }
    logf("KBM Back for the last active user: %d of 3 sites", ok);
}
static void kbm_patch(uint8_t *gui) {
    uint32_t want = (uint32_t)(uintptr_t)(gui + GUI_KBM_ACTIVATE_RVA), mine = (uint32_t)(uintptr_t)&kbm_activate;
    if (*(uint32_t *)(gui + GUI_KBM_ACTIVATE_VT_RVA) != want || memcmp(gui + GUI_KBM_ACTIVATE_RVA, "\x55\x8b\xec", 3)) {
        logf("KBM gameui Keyboard/Mouse page differs: guest rows left stock"); return;
    }
    g_kbm_gui = gui;
    kbm_back_patch(gui);
    logf("KBM guest rows hook: %d", (int)write_code(gui + GUI_KBM_ACTIVATE_VT_RVA, (const uint8_t *)&mine, 4));
}
// Pad binds for players 3-4 (user report 2026-12-08: player 3's START did not open the Start menu, while START still
// voted because the vote panel reads the key itself). Binds are per pad: the stock cfg/360controller.cfg binds pad 1
// and, with `cmd2`, pad 2; pads 3-4 had none, so their START (key 0xb9 / 0xd9) ran nothing. These are the stock
// `cmd2 bind` lines, sent for cmd3 and cmd4 once gameui.dll is in (a cfg inside the addon VPK is not found by `exec`,
// run p4_pad7). The game saves them in config.cfg; the stock game has no players 3-4 to use them.
static const char *const PAD_BINDS[] = {
    "bind \"A_BUTTON\" \"+jump;+menuAccept\"",
    "bind \"B_BUTTON\" \"+reload\"",
    "bind \"X_BUTTON\" \"+use\"",
    "bind \"Y_BUTTON\" \"lastinv\"",
    "bind \"R_TRIGGER\" \"+attack\"",
    "bind \"L_TRIGGER\" \"+attack2\"",
    "bind \"R_SHOULDER\" \"+lookspin\"",
    "bind \"L_SHOULDER\" \"toggle_duck\"",
    "bind \"STICK1\" \"vocalize smartlook\"",
    "bind \"STICK2\" \"+zoom\"",
    "bind \"BACK\" \"togglescores\"",
    "bind \"START\" \"gameui_activate\"",
    "bind \"S1_UP\" \"+menuUp\"",
    "bind \"S1_DOWN\" \"+menuDown\"",
    "bind \"UP\" \"impulse 100\"",
    "bind \"LEFT\" \"slot3\"",
    "bind \"RIGHT\" \"slot4\"",
    "bind \"DOWN\" \"slot5\""};
// Called from the active-slot hot path: the client's engine pointer is still null when gameui.dll loads (run p4_pad8),
// so retry twice a second until it is there, then send once.
static void pads34_bind() {
    static bool sent; static DWORD last;
    if (sent || !g_idle_done) return;
    DWORD now = GetTickCount(); if (now - last < 500) return;
    last = now;
    void *ec = g_cli ? *(void **)(g_cli + CLI_ENGINECLIENT_RVA) : nullptr;
    if (!ec) return;
    sent = true;
    char b[128];
    for (int n = 3; n <= 4; ++n)
        for (const char *x : PAD_BINDS) {
            snprintf(b, sizeof b, "cmd%d %s", n, x);
            ((void(__thiscall *)(void *, const char *))vt(ec)[0x1ac / 4])(ec, b);   // ClientCmd_Unrestricted
        }
    logf("PADS34 binds sent for players 3 and 4 (%d each)", (int)(sizeof PAD_BINDS / sizeof *PAD_BINDS));
}
static void idle_register() {
    if (g_idle_done || !g_lobby_cmd_done) return;
    static DWORD last; DWORD now = GetTickCount();
    if (now - last < 250) return;                                      // called from a hot path until gameui.dll is in
    last = now;
    uint8_t *gui = (uint8_t *)GetModuleHandleA("gameui.dll");
    if (!gui) return;
    g_idle_done = true;
    kbm_patch(gui);
    uint8_t exp[5] = {0x68}; uint32_t v = (uint32_t)(uintptr_t)(gui + GUI_GOIDLE_STR_RVA); memcpy(exp + 1, &v, 4);
    if (memcmp(gui + GUI_GOIDLE_PUSH_RVA, exp, 5) || strcmp((const char *)gui + GUI_GOIDLE_STR_RVA, "go_away_from_keyboard")) {
        logf("IDLE gameui GoIdle site differs: Take a Break left stock"); return;
    }
    ((void *(__thiscall *)(void *, const char *, void *, const char *, int, void *))(g_eng + bld().eng_concmd_ctor))(
        g_idle_cmd, g_idle_name, (void *)&idle_cmd, "Local co-op: Take a Break for the player who used the menu.", 0xa0000, nullptr);
    uint32_t n = (uint32_t)(uintptr_t)g_idle_name;
    logf("IDLE command registered, gameui GoIdle redirected: %d", (int)write_code(gui + GUI_GOIDLE_PUSH_RVA + 1, (const uint8_t *)&n, 4));
}

// ---------------------------------------------------------------- M6 allocation probe (client.dll, P1.2)
// The spec redirects the `call 0x10042ac0` (operator new: g_pMemAlloc vf1, then memset) of each M6 allocation to here.
// The size must be the enlarged one (players 0x29f0, Witch 0x1318); anything else means the M6 immediate did not take.
static const uint32_t CLI_NEW_RVA = 0x42ac0;
extern "C" __declspec(dllexport) void *__cdecl helper_m6_alloc(size_t n) {
    volatile Status &s = g_l4d2_4p_status;
    if (n != 0x29f0 && n != 0x1318) {
        s.m6_bad_size = (uint32_t)n; s.trap_code = 0xDEAD4007; s.trap_eip = (uint32_t)(uintptr_t)__builtin_return_address(0);
        logf("TRIPWIRE M6 allocation of size %x (expected 29f0 or 1318) from %08x", (unsigned)n, s.trap_eip);
        die(0xDEAD4007, "tripwire");
    }
    void *p = ((void *(__cdecl *)(size_t))(g_cli + CLI_NEW_RVA))(n);
    if (n == 0x29f0) s.m6_players++; else s.m6_witch++;
    return p;
}

// ---------------------------------------------------------------- 3-player split-screen layout (client.dll, P1.2)
// The spec sends the 3-player branch of VGUI_UpdateScreenSpaceBounds 0x101b3450 here (docs/phase2n-splitscreen-layout.md).
// `slots` is that function's list of active slots in screen order; (x, y, w, h) is the game's own client-area rectangle
// it was called with, so the layout follows the real window size. Rect table = the game's 4-entry table 0x107a2020
// (stride 0x14: x, y, w, h), read back for both rendering and HUD bounds by 0x101b2c70.
//   T   (default): P1 top-left quarter, P2 top-right quarter, P3 whole bottom half.
//   2x2 (L4D2_4P_LAYOUT3=2x2): P1 top-left, P2 top-right, P3 bottom-left, bottom-right unused.
// Odd sizes: the right / bottom cell takes the extra pixel, so the cells tile the rectangle exactly (no gap, no overlap).
static int g_layout3_2x2 = -1;
extern "C" __declspec(dllexport) void __cdecl helper_layout3(const int *slots, int x, int y, int w, int h) {
    if (g_layout3_2x2 < 0) { char v[8] = {0}; g_layout3_2x2 = GetEnvironmentVariableA("L4D2_4P_LAYOUT3", v, sizeof v) && !_stricmp(v, "2x2"); }
    int hw = w / 2, hh = h / 2;
    int r[3][4] = {{x, y, hw, hh}, {x + hw, y, w - hw, hh},
                   {x, y + hh, g_layout3_2x2 ? hw : w, h - hh}};
    for (int i = 0; i < 3; ++i) {
        int sl = slots[i];
        if (sl < 0 || sl > 3) continue;                                    // the table has 4 entries
        int *e = (int *)(g_cli + 0x7a2020 + sl * 0x14);
        e[0] = r[i][0]; e[1] = r[i][1]; e[2] = r[i][2]; e[3] = r[i][3];
    }
    static int last[5];
    if (last[0] != x || last[1] != y || last[2] != w || last[3] != h || last[4] != g_layout3_2x2 + 1) {
        last[0] = x; last[1] = y; last[2] = w; last[3] = h; last[4] = g_layout3_2x2 + 1;
        logf("LAYOUT3 %s area %d,%d %dx%d: slot %d %d,%d %dx%d  slot %d %d,%d %dx%d  slot %d %d,%d %dx%d", g_layout3_2x2 ? "2x2" : "T",
             x, y, w, h, slots[0], r[0][0], r[0][1], r[0][2], r[0][3], slots[1], r[1][0], r[1][1], r[1][2], r[1][3],
             slots[2], r[2][0], r[2][1], r[2][2], r[2][3]);
    }
}

// ---------------------------------------------------------------- patching
static bool resolve(const Term &t, int64_t *v) {
    uint8_t *p = nullptr;
    switch (t.sym) {
    case S_CB: p = g_base[mod_index("client.dll")]; break;
    case S_SB: p = g_base[mod_index("server.dll")]; break;
    case S_EB: p = g_base[mod_index("engine.dll")]; break;
    case S_SA: p = g_side; break;
    case S_CT: p = (uint8_t *)g_l4d2_4p_status.ctr; break;
    case S_T: p = t.idx < g_ntr ? g_tr[t.idx].addr : nullptr; break;
    case S_S: p = t.idx < g_nst ? g_st[t.idx].addr : nullptr; break;
    case S_HSV: p = (uint8_t *)&helper_sv_setupvis; break;
    case S_HV345: p = (uint8_t *)&helper_vf345; break;
    case S_HHUD: p = nullptr; break;                                // optional stage, not provided
    case S_HSLOT: p = (uint8_t *)&helper_set_active_slot; break;
    case S_CAP: *v = g_l4d2_4p_status.cap; return g_l4d2_4p_status.cap != 0;
    case S_HM6: p = (uint8_t *)&helper_m6_alloc; break;
    case S_HLAY3: p = (uint8_t *)&helper_layout3; break;
    case S_HPAD: p = (uint8_t *)&helper_pad_slot; break;
    case S_HCOND: p = (uint8_t *)&helper_hudcond; break;
    }
    *v = (int64_t)(uintptr_t)p;
    return p != nullptr;
}

// buf = bytes destined for final address `dst`; apply fixups [f0, f0+n)
static bool apply_fixups(uint8_t *buf, uint32_t len, uintptr_t dst, uint32_t f0, uint32_t n) {
    for (uint32_t i = 0; i < n; ++i) {
        Fix &f = g_fix[f0 + i];
        if (f.at + 4u > len) return false;
        int64_t v = f.addend;
        for (int k = 0; k < f.nt; ++k) { int64_t s; if (!resolve(f.t[k], &s)) return false; v += f.t[k].sign * s; }
        if (v % f.div) return false;                                 // the spec guarantees exact division
        v /= f.div;
        if (f.kind == 'r') v -= (int64_t)(dst + f.at + 4);
        uint32_t u = (uint32_t)v; memcpy(buf + f.at, &u, 4);
    }
    return true;
}

static uint8_t *pool(uint32_t n, DWORD prot) {
    uint8_t *p = (uint8_t *)VirtualAlloc(nullptr, n, MEM_RESERVE | MEM_COMMIT, prot);
    if (p && g_npools < 8) { g_pools[g_npools].p = p; g_pools[g_npools].n = n; ++g_npools; }
    return p;
}

static bool write_code(uint8_t *dst, const uint8_t *src, uint32_t n) {
    DWORD old;
    if (!VirtualProtect(dst, n, PAGE_EXECUTE_READWRITE, &old)) return false;
    memcpy(dst, src, n);
    VirtualProtect(dst, n, old, &old);
    return true;
}

// All checks first, then storage, trampolines, site writes. Returns false with nothing written to the module if any
// check fails; a failure after the first site write is impossible by construction (only VirtualProtect could fail).
static bool patch_module(int mi, uint8_t *base) {
    ModSpec &m = g_mods[mi];
    uint32_t delta = (uint32_t)(uintptr_t)base - m.pref, nw = 0, nt = 0, ns = 0;
    uint8_t buf[64];
    for (int i = 0; i < g_nwr; ++i) {                               // 1. every expected byte
        Wr &w = g_wr[i]; if (w.mod != mi) continue; ++nw;
        memcpy(buf, g_bytes + w.exp_off, w.len);
        for (int o = 0; o + 4 <= w.len; ++o) if (w.relocmask >> o & 1) { uint32_t v; memcpy(&v, buf + o, 4); v += delta; memcpy(buf + o, &v, 4); }
        if (memcmp(buf, base + w.rva, w.len)) { logf("  W expected mismatch %s+%x", m.name, w.rva); return false; }
    }
    uint32_t tsz = 0, ssz = 0;
    for (int i = 0; i < g_ntr; ++i) if (g_tr[i].mod == mi) { tsz += (g_tr[i].len + 15) & ~15u; ++nt; }
    for (int i = 0; i < g_nst; ++i) if (g_st[i].mod == mi) { ssz = (ssz + g_st[i].align - 1) & ~(g_st[i].align - 1); ssz += g_st[i].size; ++ns; }
    if (!nw) return true;
    // 2. new storage (M1/M2): copy the in-memory block (file data + relocations, before DllMain), zero the rest
    if (ns) {
        uint8_t *sp = pool(ssz, PAGE_READWRITE); if (!sp) { logf("  store pool alloc failed"); return false; }
        uint32_t off = 0;
        for (int i = 0; i < g_nst; ++i) {
            Store &s = g_st[i]; if (s.mod != mi) continue;
            off = (off + s.align - 1) & ~(s.align - 1); s.addr = sp + off; off += s.size;
            memcpy(s.addr, base + s.lo, s.copy);
            g_l4d2_4p_status.stores_placed++;
        }
    }
    // 3. trampolines: place, fix up, then RX
    uint8_t *tp = nullptr;
    if (nt) {
        tp = pool(tsz, PAGE_READWRITE); if (!tp) { logf("  trampoline pool alloc failed"); return false; }
        uint32_t off = 0;
        for (int i = 0; i < g_ntr; ++i) if (g_tr[i].mod == mi) { g_tr[i].addr = tp + off; off += (g_tr[i].len + 15) & ~15u; }
        for (int i = 0; i < g_ntr; ++i) {
            Tramp &t = g_tr[i]; if (t.mod != mi) continue;
            memcpy(t.addr, g_bytes + t.code_off, t.len);
            if (!apply_fixups(t.addr, t.len, (uintptr_t)t.addr, t.fix0, t.nfix)) { logf("  trampoline %d fixup failed", i); return false; }
            g_l4d2_4p_status.tramps_placed++;
        }
        DWORD old; if (!VirtualProtect(tp, tsz, PAGE_EXECUTE_READ, &old)) { logf("  trampoline protect failed"); return false; }
        FlushInstructionCache(GetCurrentProcess(), tp, tsz);
    }
    // 4. resolve every site write before the first one is made
    uint8_t *all = (uint8_t *)halloc(nw * 32);
    for (int i = 0, k = 0; i < g_nwr; ++i) {
        Wr &w = g_wr[i]; if (w.mod != mi) continue;
        memcpy(all + 32 * k, g_bytes + w.rep_off, w.len);
        if (!apply_fixups(all + 32 * k, w.len, (uintptr_t)(base + w.rva), w.fix0, w.nfix)) { logf("  W fixup failed %s+%x", m.name, w.rva); return false; }
        ++k;
    }
    for (int i = 0, k = 0; i < g_nwr; ++i) {                        // 5. site writes
        Wr &w = g_wr[i]; if (w.mod != mi) continue;
        if (!write_code(base + w.rva, all + 32 * k++, w.len)) die(0xDEAD4003, "VirtualProtect failed mid-patch");
        g_l4d2_4p_status.writes_done++;
    }
    HeapFree(GetProcessHeap(), 0, all);
    FlushInstructionCache(GetCurrentProcess(), base, m.size);
    logf("%s PATCHED: %u writes, %u trampolines (%p, %u B), %u stores (%u B)", m.name, nw, nt, tp, tsz, ns, ssz);
    return true;
}

// ---------------------------------------------------------------- tripwires
static bool in_pools(uintptr_t a) {
    for (int i = 0; i < g_npools; ++i) if (a >= (uintptr_t)g_pools[i].p && a < (uintptr_t)g_pools[i].p + g_pools[i].n) return true;
    return false;
}

static LONG CALLBACK veh(EXCEPTION_POINTERS *ep) {
    DWORD code = ep->ExceptionRecord->ExceptionCode; CONTEXT *c = ep->ContextRecord;
    uintptr_t addr = code == EXCEPTION_ACCESS_VIOLATION ? ep->ExceptionRecord->ExceptionInformation[1] : 0;
    bool trap = code == EXCEPTION_ILLEGAL_INSTRUCTION && in_pools(c->Eip);
    bool side = code == EXCEPTION_ACCESS_VIOLATION && g_side && addr >= (uintptr_t)g_side && addr < (uintptr_t)g_side + SIDE_SIZE;
    if (!trap && !side) return EXCEPTION_CONTINUE_SEARCH;
    volatile Status &s = g_l4d2_4p_status;
    s.trap_code = code; s.trap_eip = c->Eip; s.trap_addr = (uint32_t)addr;
    uint32_t r[8] = {c->Eax, c->Ecx, c->Edx, c->Ebx, c->Esp, c->Ebp, c->Esi, c->Edi};
    for (int i = 0; i < 8; ++i) s.trap_regs[i] = r[i];
    logf("TRIPWIRE %s eip %08lx addr %08x eax %08lx ecx %08lx edx %08lx ebx %08lx esp %08lx ebp %08lx esi %08lx edi %08lx",
         trap ? "ud2 in trampoline (slot outside 0..3 or wrong this)" : "side-arena access (no-access in P1.1)",
         c->Eip, (unsigned)addr, c->Eax, c->Ecx, c->Edx, c->Ebx, c->Esp, c->Ebp, c->Esi, c->Edi);
    die(trap ? 0xDEAD4001 : 0xDEAD4002, "tripwire");
    return EXCEPTION_CONTINUE_SEARCH;
}

// ---------------------------------------------------------------- client per-slot sampling (P1.2 diagnostics)
// About 1 Hz, from this thread (plain reads, no game calls; values may be torn mid-frame, they are diagnostics only):
// MainViewOrigin(slot) (0x101b9c00 -> 0x107a25d8 + slot*12, M1 store), s_pLocalPlayer[slot] (0x10726bd8, store), and
// the prediction Split_t dwords (slots 0-1 at client 0x107b2e18 + 0x18 + slot*0x14, slot 2 at SIDE_ARENA + 0x6fec).
static uint8_t *store_of(uint32_t lo_rva) {
    int ci = mod_index("client.dll");
    for (int i = 0; i < g_nst; ++i) if (g_st[i].mod == ci && g_st[i].lo == lo_rva) return g_st[i].addr;
    return nullptr;
}

// Controller diagnostics: what XInput reports INSIDE the game process (where Steam Input's virtual pads appear when
// Steam translates a PlayStation / Switch pad). Logs a PADS line when the set of connected users changes, and a
// PADUSE line once a minute with each user's input packet count (shows which pads are actually being used).
// It does not see pads the game reads through the Steam Input API (SteamInput006) instead of XInput.
struct XState { DWORD pkt; WORD buttons; BYTE lt, rt; SHORT lx, ly, rx, ry; };
static void sample_pads() {
    static DWORD(WINAPI *get)(DWORD, XState *) = nullptr; static bool tried; static int lastmask = -1, tick; static DWORD pk0[4], used[4];
    if (!tried) { tried = true; if (HMODULE h = LoadLibraryW(L"xinput1_4.dll")) get = (DWORD(WINAPI *)(DWORD, XState *))GetProcAddress(h, "XInputGetState"); }
    if (!get) return;
    int mask = 0;
    for (DWORD i = 0; i < 4; ++i) {
        XState s; if (get(i, &s) != 0) continue;
        mask |= 1 << i;
        if (s.pkt != pk0[i]) { used[i]++; pk0[i] = s.pkt; }
    }
    if (mask != lastmask) { lastmask = mask; logf("PADS xinput users connected mask %x (user0..3 = %d%d%d%d)", mask, mask & 1, mask >> 1 & 1, mask >> 2 & 1, mask >> 3 & 1); }
    if (++tick % 60 == 0) { logf("PADUSE active seconds in the last minute: user0 %lu user1 %lu user2 %lu user3 %lu", used[0], used[1], used[2], used[3]); memset(used, 0, sizeof used); }
}

static void sample_client() {
    if (!g_cli || !(g_l4d2_4p_status.patched_mask >> mod_index("client.dll") & 1)) return;
    uint8_t *vo = store_of(0x7a25d8), *lp = store_of(0x726bd8);
    char line[640]; int n = snprintf(line, sizeof line, "CPOS");
    for (uint32_t slot = 0; slot < g_l4d2_4p_status.cap && n < (int)sizeof line - 120; ++slot) {
        float *v = vo ? (float *)(vo + slot * 12) : nullptr;
        uint32_t pl = lp ? *(volatile uint32_t *)(lp + slot * 4) : 0;
        uint32_t *pr = slot < 2 ? (uint32_t *)(g_cli + 0x7b2e18 + 0x18 + slot * 0x14) : (g_side ? (uint32_t *)(g_side + 0x6fec + (slot - 2) * 0x14) : nullptr);
        n += snprintf(line + n, sizeof line - n, " s%u view %.1f %.1f %.1f lp %08x pred", slot, v ? v[0] : 0.f, v ? v[1] : 0.f,
                      v ? v[2] : 0.f, pl);
        for (int k = 0; k < 5 && pr; ++k) n += snprintf(line + n, sizeof line - n, " %x", pr[k]);
    }
    logf("%s", line);
    static int lastr[16];
    int *t = (int *)(g_cli + 0x7a2020), cur[16];
    for (int i = 0; i < 4; ++i) for (int k = 0; k < 4; ++k) cur[i * 4 + k] = t[i * 5 + k];
    if (memcmp(cur, lastr, sizeof cur)) {
        memcpy(lastr, cur, sizeof cur);
        logf("RECTS s0 %d,%d %dx%d s1 %d,%d %dx%d s2 %d,%d %dx%d s3 %d,%d %dx%d", cur[0], cur[1], cur[2], cur[3], cur[4], cur[5], cur[6],
             cur[7], cur[8], cur[9], cur[10], cur[11], cur[12], cur[13], cur[14], cur[15]);
    }
}

// ---------------------------------------------------------------- periodic heap validation (plan 4.5 P1.2 item 6)
// Every 10 s: HeapValidate(h, 0, NULL) on every process heap. A corrupt heap logs and terminates (0xDEAD4006).
// The same thread samples the client per-slot state once a second (P1.2).
static DWORD WINAPI heap_thread(LPVOID) {
    HANDLE hs[64];
    for (;;) {
        for (int t = 0; t < 10; ++t) {
            Sleep(1000);
            if (g_l4d2_4p_status.cap > 2) { AcquireSRWLockShared(&g_cli_lock); sample_client(); ReleaseSRWLockShared(&g_cli_lock); }
            sample_pads();
        }
        DWORD n = GetProcessHeaps(64, hs); if (n > 64) n = 64;
        for (DWORD i = 0; i < n; ++i)
            if (!HeapValidate(hs[i], 0, nullptr)) {
                g_l4d2_4p_status.heap_bad++; g_l4d2_4p_status.heap_bad_handle = (uint32_t)(uintptr_t)hs[i];
                g_l4d2_4p_status.trap_code = 0xDEAD4006;
                logf("TRIPWIRE HeapValidate failed for heap %p", (void *)hs[i]);
                die(0xDEAD4006, "heap corruption");
            }
        g_l4d2_4p_status.heap_checks++;
    }
}

// ---------------------------------------------------------------- per-module flow
static void on_module(int mi, uint8_t *base, uint32_t via) {
    if (g_l4d2_4p_status.mod[mi].seen) return;
    g_base[mi] = base;
    if (!_stricmp(g_mods[mi].name, "engine.dll")) g_eng = base; else if (!_stricmp(g_mods[mi].name, "client.dll")) g_cli = base;
    bool ok = verify_module(mi, base, via);
    bool has_patches = false;
    for (int i = 0; i < g_nwr && !has_patches; ++i) has_patches = g_wr[i].mod == mi;
    if (!has_patches && ok) return;                             // e.g. engine.dll: verified, nothing to patch
    const char *why = !ok ? "verify gate failed" : g_refuse_patch ? "patching refused earlier"
                    : (via != 1 && !SELFTEST_BUILD) ? "module was loaded before the runtime (its DllMain already ran)" : nullptr;
    if (!why && !patch_module(mi, base)) why = "patch precheck failed";
    if (!why) {
        g_l4d2_4p_status.patched_mask |= 1u << mi;
        if (!_stricmp(g_mods[mi].name, "engine.dll"))
            g_l4d2_4p_status.slot_hooked = *(uint32_t *)(base + ENG_VT_SLOT_RVA) == (uint32_t)(uintptr_t)&helper_set_active_slot;
        return;
    }
    g_refuse_patch = true;
    logf("%s NOT patched: %s", g_mods[mi].name, why);
    if (g_l4d2_4p_status.patched_mask) die(0xDEAD4004, "a module was patched but another failed - refusing a half-patched game");
}

// ---------------------------------------------------------------- loader notification
struct UNICODE_STRING_ { USHORT Length, MaximumLength; PWSTR Buffer; };
struct LDR_NOTIF { ULONG Flags; const UNICODE_STRING_ *FullDllName, *BaseDllName; PVOID DllBase; ULONG SizeOfImage; };
typedef VOID(CALLBACK *LDR_CB)(ULONG, const LDR_NOTIF *, PVOID);
typedef LONG(NTAPI *RegFn)(ULONG, LDR_CB, PVOID, PVOID *);
typedef LONG(NTAPI *UnregFn)(PVOID);
static PVOID g_cookie, g_veh;

static int match_name(const wchar_t *s, USHORT bytes) {
    char n[32]; int len = bytes / 2; if (len > 31) len = 31;
    for (int i = 0; i < len; ++i) n[i] = (char)s[i];
    n[len] = 0; return mod_index(n);
}

static VOID CALLBACK on_dll(ULONG reason, const LDR_NOTIF *d, PVOID) {
    if (reason == 2 && d && d->DllBase == g_cli && g_cli) {     // 2 = UNLOADED (sent before unmapping): stop the sampler
        AcquireSRWLockExclusive(&g_cli_lock); g_cli = nullptr; ReleaseSRWLockExclusive(&g_cli_lock);   // p4_menu2 AV at exit
        logf("notify unloaded: client.dll, client sampling stopped");
        return;
    }
    if (reason != 1 || !d || !d->BaseDllName) return;          // 1 = LDR_DLL_NOTIFICATION_REASON_LOADED
    logf("notify loaded: %.*ls at %p", d->BaseDllName->Length / 2, d->BaseDllName->Buffer, d->DllBase);
    int mi = match_name(d->BaseDllName->Buffer, d->BaseDllName->Length);
    if (mi >= 0) on_module(mi, (uint8_t *)d->DllBase, 1);
}

static bool env(const wchar_t *k, wchar_t *out, DWORD n) { return GetEnvironmentVariableW(k, out, n) > 0; }

static void scan_loaded(uint32_t via) {
    for (int i = 0; i < g_nmods; ++i) {
        wchar_t w[32]; MultiByteToWideChar(CP_ACP, 0, g_mods[i].name, -1, w, 32);
        if (HMODULE h = GetModuleHandleW(w)) on_module(i, (uint8_t *)h, via);
    }
}

static void attach() {
    g_t0 = GetTickCount();
    g_l4d2_4p_status.selftest_build = SELFTEST_BUILD;
    wchar_t logp[MAX_PATH], specp[MAX_PATH], exe[MAX_PATH];
    if (env(L"L4D2_4P_LOG", logp, MAX_PATH))
        g_log = CreateFileW(logp, FILE_APPEND_DATA, FILE_SHARE_READ, nullptr, OPEN_ALWAYS, 0, nullptr);
    logf("l4d2_4p P1.x attach (pid %lu)%s", GetCurrentProcessId(), SELFTEST_BUILD ? " SELFTEST BUILD" : "");
    GetModuleFileNameW(nullptr, exe, MAX_PATH);
    const wchar_t *cl = GetCommandLineW();
    size_t el = wcslen(exe);
    if (!SELFTEST_BUILD) {
        if (el < 14 || _wcsicmp(exe + el - 14, L"left4dead2.exe")) { g_l4d2_4p_status.refused_reason = 1; logf("refused: not left4dead2.exe"); return; }
        if (!wcsstr(cl, L" -insecure")) { g_l4d2_4p_status.refused_reason = 2; logf("refused: no -insecure on command line"); return; }
    }
    if (!env(L"L4D2_4P_SPEC", specp, MAX_PATH) || !load_spec(specp)) { g_l4d2_4p_status.refused_reason = 3; logf("refused: spec"); return; }
    // P1.1 = cap 2, every side page no-access. P1.2 = cap 3: the spec's SIDEPAGE records open the slot-2 pages only.
    if (!strcmp(g_stage, "P1.1") && !g_side_rw) { g_l4d2_4p_status.stage = 11; g_l4d2_4p_status.cap = 2; }
    else if (!strcmp(g_stage, "P1.2") && g_side_rw) { g_l4d2_4p_status.stage = 12; g_l4d2_4p_status.cap = 3; }
    else if (!strcmp(g_stage, "FINAL") && g_side_rw) { g_l4d2_4p_status.stage = 14; g_l4d2_4p_status.cap = 4; }   // P4: 4 players, slot-3 side pages read/write
    else { g_l4d2_4p_status.refused_reason = 5; logf("refused: stage %s with side pages %x (P1.1 needs none, P1.2 needs some)", g_stage, g_side_rw); return; }
    g_side = (uint8_t *)VirtualAlloc(nullptr, SIDE_SIZE, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    g_l4d2_4p_status.side_arena = (uint32_t)(uintptr_t)g_side;
    if (!g_side) { g_l4d2_4p_status.refused_reason = 6; logf("refused: side arena"); return; }
    for (uint32_t pg = 0; pg < SIDE_SIZE / 0x1000; ++pg) {
        if (!(g_side_rw >> pg & 1)) continue;
        DWORD old; if (!VirtualProtect(g_side + pg * 0x1000, 0x1000, PAGE_READWRITE, &old)) { g_l4d2_4p_status.refused_reason = 6; logf("refused: side page %u", pg); return; }
        g_l4d2_4p_status.side_rw_pages++;
    }
    logf("stage %s cap %u, side pages read/write mask %x", g_stage, g_l4d2_4p_status.cap, g_side_rw);
    g_veh = AddVectoredExceptionHandler(1, veh);
    auto reg = (RegFn)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "LdrRegisterDllNotification");
    if (!reg || reg(0, on_dll, nullptr, &g_cookie) != 0) { g_l4d2_4p_status.refused_reason = 4; logf("refused: LdrRegisterDllNotification"); return; }
    g_l4d2_4p_status.active = 1;
    if (!SELFTEST_BUILD) CloseHandle(CreateThread(nullptr, 0, heap_thread, nullptr, 0, nullptr));
    scan_loaded(2);                                             // modules mapped before we were loaded (verify; patch refused)
}

#if SELFTEST_BUILD
// Self-test only: images mapped with DONT_RESOLVE_DLL_REFERENCES get no load notification (and run no code), so
// selftest.exe calls this, then l4d2_4p_manifest() to record where everything was placed.
extern "C" __declspec(dllexport) void l4d2_4p_scan_loaded() { if (g_l4d2_4p_status.active) scan_loaded(2); }

extern "C" __declspec(dllexport) int l4d2_4p_manifest(const wchar_t *path) {
    FILE *f = _wfopen(path, L"w"); if (!f) return 0;
    for (int i = 0; i < g_nmods; ++i) fprintf(f, "BASE %s %p\n", g_mods[i].name, (void *)g_base[i]);
    fprintf(f, "SA %p\nCT %p\nH_SV %p\nH_V345 %p\nH_SLOT %p\nH_M6 %p\nH_LAYOUT3 %p\nH_PAD %p\nH_HUDCOND %p\n",(void *)g_side, (void *)g_l4d2_4p_status.ctr,
            (void *)&helper_sv_setupvis, (void *)&helper_vf345, (void *)&helper_set_active_slot, (void *)&helper_m6_alloc, (void *)&helper_layout3, (void *)&helper_pad_slot, (void *)&helper_hudcond);
    for (int i = 0; i < g_ntr; ++i) {
        fprintf(f, "TRAMP %d %p ", i, (void *)g_tr[i].addr);
        for (int k = 0; g_tr[i].addr && k < g_tr[i].len; ++k) fprintf(f, "%02x", g_tr[i].addr[k]);
        fputc('\n', f);
    }
    for (int i = 0; i < g_nst; ++i) {
        fprintf(f, "STORE %d %p ", i, (void *)g_st[i].addr);
        for (uint32_t k = 0; g_st[i].addr && k < g_st[i].size; ++k) fprintf(f, "%02x", g_st[i].addr[k]);
        fputc('\n', f);
    }
    fclose(f); return 1;
}
#endif

BOOL WINAPI DllMain(HINSTANCE, DWORD why, LPVOID) {
    if (why == DLL_PROCESS_ATTACH) attach();
    else if (why == DLL_PROCESS_DETACH && g_cookie) {
        if (g_veh) RemoveVectoredExceptionHandler(g_veh);
        auto un = (UnregFn)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "LdrUnregisterDllNotification");
        if (un) un(g_cookie);
        logf("detach");
    }
    return TRUE;
}
