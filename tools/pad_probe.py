"""Read-only controller probe: which XInput user indices (0-3) report a connected pad, plus the HID game controllers
Windows lists. L4D2's input system reads pads through XInput, so a pad that is not an XInput device (or not exposed
as one by Steam Input / a driver) is invisible to the game.
Usage: python tools/pad_probe.py [seconds]   (polls once a second; press buttons to see packet numbers change)"""
import ctypes, subprocess, sys, time


class XINPUT_STATE(ctypes.Structure):
    _fields_ = [('dwPacketNumber', ctypes.c_uint32), ('wButtons', ctypes.c_uint16), ('bLeftTrigger', ctypes.c_uint8),
                ('bRightTrigger', ctypes.c_uint8), ('sThumbLX', ctypes.c_int16), ('sThumbLY', ctypes.c_int16),
                ('sThumbRX', ctypes.c_int16), ('sThumbRY', ctypes.c_int16)]


def xinput():
    for name in ('xinput1_4', 'xinput1_3', 'xinput9_1_0'):
        try:
            return name, ctypes.WinDLL(name)
        except OSError:
            continue
    return None, None


def main(seconds=5):
    name, x = xinput()
    print('XInput DLL:', name)
    for t in range(max(1, int(seconds))):
        row = []
        for i in range(4):
            st = XINPUT_STATE()
            rc = x.XInputGetState(i, ctypes.byref(st)) if x else -1
            row.append('user%d %s' % (i, 'connected pkt=%d buttons=%04x' % (st.dwPacketNumber, st.wButtons) if rc == 0 else 'none'))
        print('[%ds] ' % t + ' | '.join(row))
        time.sleep(1)
    ps = ("Get-PnpDevice -PresentOnly | Where-Object { $_.Class -in 'HIDClass','XnaComposite','XboxComposite' -or "
          "$_.FriendlyName -match 'game controller|xbox|dualsense|dualshock|wireless controller|pro controller|gamepad|joystick|8bitdo|vigem' } | "
          "Select-Object Status, Class, FriendlyName | Format-Table -AutoSize | Out-String -Width 200")
    print(subprocess.run(['powershell', '-NoProfile', '-Command', ps], capture_output=True, text=True).stdout)


if __name__ == '__main__':
    main(*(float(a) for a in sys.argv[1:2]))
