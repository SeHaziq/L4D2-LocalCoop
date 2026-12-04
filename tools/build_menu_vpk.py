"""Build the local co-op menu addon: build/l4d2_4p_menu.vpk (docs/phase3-local-coop-lobby.md, sections 11-12).

Reads the stock campaignflyout.res from the TESTBED update VPK (read-only), adds a "Local Co-op" row to the Play
Campaign flyout (under Single Player) and the game mode it starts, and writes a single-file VPK v1. Nothing is written
outside build/. Install = copy the VPK to <testbed>/left4dead2/addons/ (a separate, user-approved step).

  toolchain/py-venv/Scripts/python.exe tools/build_menu_vpk.py [--players N]
"""
import argparse, os, re, struct, sys, tempfile, zlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vpkls

TESTBED = r'D:/L4D2-4P-testbed/Left 4 Dead 2'
RES = 'resource/ui/l4d360ui/campaignflyout.res'
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'build', 'l4d2_4p_menu.vpk')

# The game mode localcoop (base coop) carries the player count: its convar block sets sv_rcon_banpenalty, which the map
# start reads (engine W records 18edb6 + 18edb8, FINAL spec; confirmed live, run p4_menu5). The menu row runs the stock
# "SoloPlay_<mode>" command (gameui 0x1006873b: offline session with Game/mode = <mode>), so the stock lobby opens.
# Row command: "#l4d2_4p_lobby" = runtime console command (main session's DLL); '#' = MainMenu::OnCommand passes the
# rest to the engine console (gameui 0x1006939d). Probe 2 (2026-12-02): offline session for mode localcoop, then the
# stock lobby window (type 9) opened on it. Probe 1 (`network lan` session) failed: needs a Steam lobby (run p4_menu8).
# Fallback row command: "SoloPlay_localcoop" (offline settings screen, no player list; works, run p4_menu5).
# Since the lobby join build (2026-12-02) the runtime writes the joined count into that ConVar itself, so the mode file
# has no count line by default; --players N puts a fixed count back (needed with the fallback row).
MODE = '''"localcoop"
{
	"base"		"coop"
	"maxplayers"	"4"
	"hasdifficulty"	"1"
	"DisplayTitle"	"Local Co-op"
	"Description"	"Split screen on this PC."
	"Author"	"l4d2_4p"

	convar
	{
%s		sv_lan 1
		ss_splitmode 1
		sc_mouse_sensitivity 0
		sc_mouse_sensitivity2 0
		sc_mouse_sensitivity3 0
		sc_mouse_sensitivity4 0
	}
}
'''

ROW = '''	"BtnLocalCoop"
	{
		"ControlName"			"L4D360HybridButton"
		"fieldName"				"BtnLocalCoop"
		"xpos"					"0"
		"ypos"					"40"
		"wide"					"150"
		"tall"					"20"
		"autoResize"			"1"
		"pinCorner"				"0"
		"visible"				"1"
		"enabled"				"1"
		"tabPosition"			"0"
		"wrap"					"1"
		"navUp"					"BtnSinglePlayer"
		"navDown"				"BtnPlayCoopWithAnyone"
		"labelText"				"Local Co-op"
		"tooltiptext"			"Split screen on this PC, 2 to 4 players"
		"disabled_tooltiptext"	""
		"style"					"FlyoutMenuButton"
		"command"				"#l4d2_4p_lobby"
		"ActivationType"		"1"
	}
'''

# Teammate strip per split view (main session's H_HUDCOND gives each view if_split_screen_top/_bottom/_left/_right with
# 2+ views; docs/phase2n-splitscreen-layout.md). Full-screen proportional units (480 tall), raised ~12 units vs stock r73.
HUD = 'scripts/hudlayout.res'
TEAM_BLOCK = '''	CHudTeamDisplay
	{
		"fieldName" "CHudTeamDisplay"
		"visible" "1"
		"enabled" "1"
		"usetitlesafe"	"1"
		"xpos"		"5"
		"ypos"		"r73"
		"wide"		"f0"
		"tall"		"100"
		"if_split_screen_top"		{ "ypos" "c-85" }
		"if_split_screen_bottom"	{ "ypos" "r85" }
		"if_split_screen_left"		{ "xpos" "5"  "wide" "300" }
		"if_split_screen_right"		{ "xpos" "c5" "wide" "300" }
	}'''

def patch_hud(text):
    """Replace the one CHudTeamDisplay block of the stock hudlayout.res (keeps CRLF)."""
    m = re.search(r'\tCHudTeamDisplay\r\n\t\{.*?\r\n\t\}', text, re.S)
    assert m and text.count('CHudTeamDisplay') == 2, 'stock hudlayout.res changed'
    return text[:m.start()] + TEAM_BLOCK.replace('\n', '\r\n') + text[m.end():]

def sub(text, pat, repl):
    out, n = re.subn(pat, repl, text)
    assert n == 1, 'stock campaignflyout.res changed: %r matched %d times' % (pat, n)
    return out

def build_files(camp, players, hud):
    """camp, hud = stock campaignflyout.res / hudlayout.res text -> {vpk path: text}"""
    # Play Campaign flyout: new row at ypos 40 under Single Player, the three rows below move down
    for y in (80, 60, 40):
        camp = sub(camp, r'("ypos"\s+)"%d"' % y, r'\1"%d"' % (y + 20))
    camp = sub(camp, r'("tall"\s+)"105"(\s+\[\$WIN32\])', r'\1"125"\2')
    camp = sub(camp, r'("navUp"\s+"BtnQuickMatch"\s+"navDown"\s+)"BtnPlayCoopWithAnyone"', r'\1"BtnLocalCoop"')
    camp = sub(camp, r'("navUp"\s+)"BtnSinglePlayer"', r'\1"BtnLocalCoop"')
    return {
        RES: camp[:camp.rstrip().rfind('}')] + ROW + '}\n',
        'modes/localcoop.txt': MODE % ('\t\tsv_rcon_banpenalty %d\n' % players if players else ''),
        HUD: patch_hud(hud),
        'addoninfo.txt': ('"AddonInfo"\n{\n\t"addontitle"\t"L4D2 4P local co-op menu"\n\t"addonversion"\t"0.4"\n'
                          '\t"addonDescription"\t"Adds Local Co-op (split screen, 2 to 4 players) to Play Campaign."\n}\n'),
    }

def vpk1(files):
    """Single-file VPK v1: all data embedded after the tree (archive index 0x7fff)."""
    tree = b''; data = b''; by = {}
    for path, blob in files.items():
        d, f = path.rsplit('/', 1) if '/' in path else (' ', path)   # ' ' = VPK root
        name, ext = f.rsplit('.', 1)
        by.setdefault(ext, {}).setdefault(d, []).append((name, blob))
    for ext, dirs in by.items():
        tree += ext.encode() + b'\0'
        for d, items in dirs.items():
            tree += d.encode() + b'\0'
            for name, blob in items:
                tree += name.encode() + b'\0' + struct.pack('<IHHIIH', zlib.crc32(blob), 0, 0x7fff, len(data), len(blob), 0xffff)
                data += blob
            tree += b'\0'
        tree += b'\0'
    tree += b'\0'
    return struct.pack('<III', 0x55aa1234, 1, len(tree)) + tree + data

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--players', type=int, choices=[0, 2, 3, 4], default=0,
                    help='fixed player count in the mode file; 0 (default) = none, the runtime lobby sets the count')
    a = ap.parse_args()
    with tempfile.TemporaryDirectory() as t:
        f = os.path.join(t, 'stock.res')
        assert vpkls.extract(TESTBED + '/update/pak01_dir.vpk', RES, f), 'stock campaignflyout.res not found'
        camp = open(f, 'rb').read().decode('latin1')
        assert vpkls.extract(TESTBED + '/update/pak01_dir.vpk', HUD, f), 'stock hudlayout.res not found'
        hud = open(f, 'rb').read().decode('latin1')
    files = {k: v.encode('latin1') for k, v in build_files(camp, a.players, hud).items()}
    blob = vpk1(files)
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    open(OUT, 'wb').write(blob)
    # self-check: read the tree back with the project's reader and compare every file
    tree_len = struct.unpack_from('<I', blob, 8)[0]; seen = {}
    for p, arc, off, ln, pd in vpkls.entries(OUT):
        assert arc == 0x7fff and not pd
        seen[p[2:] if p.startswith(' /') else p] = blob[12 + tree_len + off: 12 + tree_len + off + ln]
    assert seen == files, 'VPK round trip failed'
    for k, v in files.items():
        s = v.decode('latin1'); assert s.count('{') == s.count('}') and s.count('"') % 2 == 0, k
    c = files[RES].decode('latin1')
    assert c.count('"#l4d2_4p_lobby"') == 1 and (b'sv_rcon_banpenalty' in files['modes/localcoop.txt']) == bool(a.players)
    assert [int(y) for y in re.findall(r'"ypos"\s+"(\d+)"', c)] == [0, 0, 20, 60, 80, 100, 40]   # background, 5 stock rows, new row
    h = files[HUD].decode('latin1'); hs = hud
    assert h.count('if_split_screen_bottom') == 1 and len(h) - len(hs) == len(TEAM_BLOCK.replace('\n', '\r\n')) - len(
        re.search(r'\tCHudTeamDisplay\r\n\t\{.*?\r\n\t\}', hs, re.S).group())   # only the team block differs
    print('OK %s  %d bytes, %d files, %d players' % (os.path.normpath(OUT), len(blob), len(files), a.players))

if __name__ == '__main__':
    main()
