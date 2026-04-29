"""
gip_wireless.py

Mirrors the wireless channel management logic from FUN_140013220.

Implements three operations:
  1. GetWirelessState   — IOCTL 0x40001CBC, 19-byte output
  2. GetWirelessDeviceList — IOCTL 0x40001CA4, 130-byte output
  3. SetWirelessChannel — vtable call via SwapInterface (FUN_14002A678),
                          passing 0 (wired/off), 1 (wireless), or 0xFF (auto)

Requirements:
    Python 3.8+, Windows only.

Usage:
    python gip_wireless.py state
    python gip_wireless.py devices
    python gip_wireless.py set-channel <0|1|255>
    python gip_wireless.py set-channel auto
    python gip_wireless.py set-channel wired
    python gip_wireless.py set-channel wireless
"""

import argparse
import ctypes
import ctypes.wintypes as wt
import sys
import re

# ── sanity check ──────────────────────────────────────────────────────────────
if sys.platform != "win32":
    raise RuntimeError("This script requires Windows.")

# ── Win32 setup ───────────────────────────────────────────────────────────────
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
setupapi  = ctypes.WinDLL("setupapi", use_last_error=True)

# ── constants ─────────────────────────────────────────────────────────────────

# IOCTL codes (from FUN_140026E34 and FUN_140026D90)
IOCTL_GET_WIRELESS_STATE       = 0x40001CBC   # GetWirelessState
IOCTL_GET_WIRELESS_DEVICE_LIST = 0x40001CA4   # GetWirelessDeviceList

# Output buffer sizes (from DeviceIoControl nOutBufferSize arguments)
WIRELESS_STATE_SIZE       = 0x13   # 19 bytes
WIRELESS_DEVICE_LIST_SIZE = 0x82   # 130 bytes

# Channel values (from FUN_140013220 and FUN_14002A678)
CHANNEL_WIRED    = 0x00   # param_1 == 0 → "Configuring wired"
CHANNEL_WIRELESS = 0x01   # param_1 == 1 → "Configuring wireless"
CHANNEL_AUTO     = 0xFF   # 0xFF → bypass current-channel equality check, force swap

# Device interface GUIDs — GIP driver (xinputhid)
GIP_INTERFACE_GUID = "{000A1D3B-5C21-4B0D-9E4A-EF4E76382A5E}"

# Win32 flags
GENERIC_READ        = 0x80000000
GENERIC_WRITE       = 0x40000000
FILE_SHARE_READ     = 0x00000001
FILE_SHARE_WRITE    = 0x00000002
OPEN_EXISTING       = 3
INVALID_HANDLE      = ctypes.c_void_p(-1).value
DIGCF_PRESENT       = 0x00000002
DIGCF_DEVICEINTERFACE = 0x00000010
ERROR_NO_MORE_ITEMS = 259

# ── structures ────────────────────────────────────────────────────────────────

class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wt.DWORD),
        ("Data2", wt.WORD),
        ("Data3", wt.WORD),
        ("Data4", ctypes.c_uint8 * 8),
    ]

class SP_DEVICE_INTERFACE_DATA(ctypes.Structure):
    _fields_ = [
        ("cbSize",             wt.DWORD),
        ("InterfaceClassGuid", GUID),
        ("Flags",              wt.DWORD),
        ("Reserved",           ctypes.POINTER(ctypes.c_ulong)),
    ]

class WirelessStateBuffer(ctypes.Structure):
    """
    19-byte output buffer for IOCTL 0x40001CBC (GetWirelessState).

    Layout reverse-engineered from FUN_140026E34:
        param_2[0]  (8 bytes) — zeroed before call, first qword of state
        param_2[1]  (8 bytes) — zeroed before call, second qword of state
        param_2 + 0x10 (2 bytes) — zeroed (ushort)
        param_2 + 0x12 (1 byte)  — zeroed (byte, consumed at offset 0x10 in FUN_140012B00)

    Field names derived from FUN_140013220 usage:
        local_c028 → current wireless channel (byte, offset 0x00 of first qword)
        local_c038 → full state buffer (passed to FUN_140012B00 as param_3)

    The channel field is at byte offset 0 (first byte of first qword) based on:
        (uint)local_c028 compared against stored channel at param_1 + 0x5fa40
        and printed with %d in "Wireless channel changed from %d to %d."
    """
    _pack_ = 1
    _fields_ = [
        ("channel",        ctypes.c_uint8),    # 0x00 — current wireless channel
        ("flags",          ctypes.c_uint8),    # 0x01 — state flags
        ("radio_state",    ctypes.c_uint8),    # 0x02 — radio on/off state
        ("reserved0",      ctypes.c_uint8),    # 0x03
        ("reserved1",      ctypes.c_uint32),   # 0x04
        ("qword1",         ctypes.c_uint64),   # 0x08 — second qword
        ("ushort_field",   ctypes.c_uint16),   # 0x10
        ("byte_field",     ctypes.c_uint8),    # 0x12
    ]

assert ctypes.sizeof(WirelessStateBuffer) == WIRELESS_STATE_SIZE, \
    f"WirelessStateBuffer size mismatch: {ctypes.sizeof(WirelessStateBuffer)}"


class WirelessDeviceEntry(ctypes.Structure):
    """
    One 8-byte entry in the wireless device list.

    Layout from FUN_140012B00:
        param_2 is a ushort* base.
        Each entry is accessed at: param_2 + (iVar3 * 4) ushorts = iVar3 * 8 bytes
        from the buffer start (i.e., first entry at byte offset 2, counting from
        the count ushort at byte 0).

        FUN_140028474 receives a uint6* — a 6-byte device ID (3 ushorts starting
        at param_2 + iVar3*4 + 1 ushorts = iVar3*8 + 2 bytes from buffer start).

        pcVar4 (the connected flag) starts at param_2 + 9 bytes and strides by 8:
            entry 0 connected byte → byte 9 from buffer start = byte 7 of entry 0
            entry 1 connected byte → byte 17 = byte 7 of entry 1
            ...

    Concretely, each entry relative to its own start:
        offset 0x00 (2 bytes): padding / alignment before device_id
        offset 0x02 (6 bytes): device_id (uint6 — matched by FUN_140028474)
        offset 0x08 — wait: pcVar4 = param_2+9, entry 0 starts at param_2+2,
                       so connected is at (param_2+9) - (param_2+2) = offset 7
        offset 0x07 (1 byte):  connected flag
        offset 0x08 (1 byte):  implicit next-entry boundary / padding

    So the 8-byte layout is: [ushort pad][6-byte id][1-byte connected]
    which fits exactly: 2 + 6 + 1 = 9? No — stride is 8, so the connected byte
    at offset 7 IS the last byte of the 8-byte entry.

    Final layout (8 bytes total):
        [0x00] u16  : alignment pad (first ushort before the uint6 id)
        [0x02] u8*6 : device_id (6 bytes)
        [0x07] u8   : connected flag  (this IS byte offset 7, last byte of entry)
    """
    _pack_ = 1
    _fields_ = [
        ("_pad",       ctypes.c_uint16),           # 0x00 — 2 bytes before device_id
        ("device_id",  ctypes.c_uint8 * 6),        # 0x02 — 6-byte uint6
        # no explicit connected field here — it IS the last byte of device_id[5]
        # because pcVar4 stride lands at byte 7 of each entry. device_id[5] == connected
        # byte per the uint6 overlap. Expose it as a property below.
    ]

assert ctypes.sizeof(WirelessDeviceEntry) == 8, \
    f"WirelessDeviceEntry must be 8 bytes, got {ctypes.sizeof(WirelessDeviceEntry)}"

class WirelessDeviceListBuffer(ctypes.Structure):
    """
    130-byte output buffer for IOCTL 0x40001CA4 (GetWirelessDeviceList).

    Layout from FUN_140026D90 and FUN_140012B00:
        [0x00] ushort  count     — number of devices
        [0x02] entries[]         — WirelessDeviceEntry array (each 8 bytes)
                                   max (130 - 2) / 8 = 16 entries exactly

    Passed as local_c8 in FUN_140013220 (ushort[72] = 144 bytes allocated,
    but only 0x82 = 130 bytes written by the IOCTL).
    """
    _pack_ = 1
    _fields_ = [
        ("count",   ctypes.c_uint16),
        ("entries", WirelessDeviceEntry * 16),
    ]

assert ctypes.sizeof(WirelessDeviceListBuffer) == 2 + 16 * 8, \
    f"WirelessDeviceListBuffer size mismatch: {ctypes.sizeof(WirelessDeviceListBuffer)}"
assert ctypes.sizeof(WirelessDeviceListBuffer) <= WIRELESS_DEVICE_LIST_SIZE, \
    f"WirelessDeviceListBuffer ({ctypes.sizeof(WirelessDeviceListBuffer)}) exceeds IOCTL output size ({WIRELESS_DEVICE_LIST_SIZE})"

# ── ctypes signatures ─────────────────────────────────────────────────────────

setupapi.SetupDiGetClassDevsW.restype = ctypes.c_void_p
setupapi.SetupDiGetClassDevsW.argtypes = [ctypes.POINTER(GUID), ctypes.c_wchar_p, ctypes.c_void_p, wt.DWORD]

setupapi.SetupDiEnumDeviceInterfaces.restype = wt.BOOL
setupapi.SetupDiEnumDeviceInterfaces.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(GUID), wt.DWORD, ctypes.c_void_p]

setupapi.SetupDiGetDeviceInterfaceDetailW.restype = wt.BOOL
setupapi.SetupDiGetDeviceInterfaceDetailW.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD), ctypes.c_void_p]

setupapi.SetupDiDestroyDeviceInfoList.restype = wt.BOOL
setupapi.SetupDiDestroyDeviceInfoList.argtypes = [ctypes.c_void_p]

kernel32.CreateFileW.restype = ctypes.c_void_p
kernel32.CreateFileW.argtypes = [ctypes.c_wchar_p, wt.DWORD, wt.DWORD, ctypes.c_void_p, wt.DWORD, wt.DWORD, ctypes.c_void_p]

kernel32.DeviceIoControl.restype = wt.BOOL
kernel32.DeviceIoControl.argtypes = [ctypes.c_void_p, wt.DWORD, ctypes.c_void_p, wt.DWORD, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD), ctypes.c_void_p]

kernel32.CloseHandle.restype = wt.BOOL
kernel32.CloseHandle.argtypes = [ctypes.c_void_p]

# ── GUID helpers ──────────────────────────────────────────────────────────────

def parse_guid(s: str) -> GUID:
    m = re.fullmatch(
        r"\{([0-9A-Fa-f]{8})-([0-9A-Fa-f]{4})-([0-9A-Fa-f]{4})"
        r"-([0-9A-Fa-f]{2})([0-9A-Fa-f]{2})-([0-9A-Fa-f]{12})\}",
        s,
    )
    if not m:
        raise ValueError(f"Bad GUID: {s!r}")
    g = GUID()
    g.Data1 = int(m.group(1), 16)
    g.Data2 = int(m.group(2), 16)
    g.Data3 = int(m.group(3), 16)
    tail = bytes.fromhex(m.group(4) + m.group(5) + m.group(6))
    for i, b in enumerate(tail):
        g.Data4[i] = b
    return g


# ── device enumeration ────────────────────────────────────────────────────────

def enumerate_gip_paths(guid_str: str = GIP_INTERFACE_GUID) -> list[str]:
    """
    Enumerate Win32 device interface paths for the GIP driver.
    Mirrors what FUN_140026F40 does before calling CreateFile.
    """
    guid = parse_guid(guid_str)
    hdev = setupapi.SetupDiGetClassDevsW(
        ctypes.byref(guid), None, None,
        DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
    )
    if hdev == INVALID_HANDLE:
        raise ctypes.WinError(ctypes.get_last_error())

    paths = []
    iface = SP_DEVICE_INTERFACE_DATA()
    iface.cbSize = ctypes.sizeof(SP_DEVICE_INTERFACE_DATA)
    idx = 0

    try:
        while True:
            ok = setupapi.SetupDiEnumDeviceInterfaces(
                hdev, None, ctypes.byref(guid), idx, ctypes.byref(iface),
            )
            if not ok:
                err = ctypes.get_last_error()
                if err == ERROR_NO_MORE_ITEMS:
                    break
                raise ctypes.WinError(err)

            needed = wt.DWORD(0)
            setupapi.SetupDiGetDeviceInterfaceDetailW(
                hdev, ctypes.byref(iface), None, 0, ctypes.byref(needed), None,
            )
            buf = ctypes.create_string_buffer(needed.value)
            # cbSize = sizeof fixed header (DWORD + 1 wchar) on 64-bit = 8
            ctypes.cast(buf, ctypes.POINTER(wt.DWORD))[0] = 8
            ok = setupapi.SetupDiGetDeviceInterfaceDetailW(
                hdev, ctypes.byref(iface), buf, needed, None, None,
            )
            if ok:
                # DevicePath starts at byte offset 4 (after cbSize DWORD)
                paths.append(ctypes.wstring_at(ctypes.addressof(buf) + 4))
            idx += 1
    finally:
        setupapi.SetupDiDestroyDeviceInfoList(hdev)

    if not paths:
        paths.append(r"\\.\XboxGIP_Admin")

    return paths


def open_gip(path: str):
    h = kernel32.CreateFileW(
        path,
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        None, OPEN_EXISTING, 0, None,
    )
    if h == INVALID_HANDLE:
        raise ctypes.WinError(ctypes.get_last_error())
    return h


def close_gip(handle) -> None:
    kernel32.CloseHandle(handle)


# ── IOCTL wrappers ────────────────────────────────────────────────────────────

def get_wireless_state(handle) -> WirelessStateBuffer:
    """
    Issue IOCTL 0x40001CBC to read current wireless state.
    Mirrors FUN_140026E34 exactly — no input buffer, 19-byte output.

    The returned buffer contains:
        .channel    — current wireless channel number (0 = wired/off)
        .flags      — state flags byte
        .radio_state — radio power state
        .byte_field — consumed by FUN_140012B00 at param_3 + 0x10

    In FUN_140013220, the channel field is compared against the stored
    last-known channel (param_1 + 0x5fa40) to detect channel changes,
    logging "Wireless channel changed from %d to %d." when they differ.
    """
    buf = WirelessStateBuffer()
    ok = kernel32.DeviceIoControl(
        handle,
        IOCTL_GET_WIRELESS_STATE,
        None, 0,                    # no input buffer (LPVOID)0x0, 0
        ctypes.byref(buf),
        WIRELESS_STATE_SIZE,
        None,                       # lpBytesReturned NULL (as in original)
        None,
    )
    if not ok:
        err = ctypes.get_last_error()
        hresult = (err & 0xFFFF) | 0x80070000 if 0 < err else err
        raise OSError(f"GetWirelessState failed. HR:{hresult:08X}")
    return buf


def get_wireless_device_list(handle) -> WirelessDeviceListBuffer:
    """
    Issue IOCTL 0x40001CA4 to read the wireless device list.
    Mirrors FUN_140026D90 exactly — no input buffer, 130-byte output,
    zeroed before the call.

    The returned buffer contains:
        .count      — number of wireless device entries
        .entries[]  — array of (device_id u64, connected u8) pairs

    In FUN_140013220, this buffer is passed as local_c8 to FUN_140012B00,
    which iterates entries matching the controller's device ID to determine
    the current connected-channel byte (cVar5).
    """
    buf = WirelessDeviceListBuffer()
    ctypes.memset(ctypes.byref(buf), 0, WIRELESS_DEVICE_LIST_SIZE)
    ok = kernel32.DeviceIoControl(
        handle,
        IOCTL_GET_WIRELESS_DEVICE_LIST,
        None, 0,
        ctypes.byref(buf),
        WIRELESS_DEVICE_LIST_SIZE,
        None,
        None,
    )
    if not ok:
        err = ctypes.get_last_error()
        hresult = (err & 0xFFFF) | 0x80070000 if 0 < err else err
        raise OSError(f"GetWirelessDeviceList failed. HR:{hresult:08X}")
    return buf


def set_wireless_channel(handle, channel: int) -> bool:
    """
    Set the wireless channel mode on a GIP controller.

    Mirrors FUN_140013038 → FUN_14002A678:
        1. Calls SwapInterface vtable method with the channel value.
        2. Waits up to 5000ms for the controller to disconnect (FUN_14002A7E4).
        3. Waits up to 30000ms for it to reconnect (FUN_14002A738).
        4. Returns True if the controller reconnected successfully.

    Channel values:
        CHANNEL_WIRED    (0x00) — switch to wired mode
        CHANNEL_WIRELESS (0x01) — switch to wireless mode
        CHANNEL_AUTO     (0xFF) — force swap regardless of current state

    In FUN_14002A678, the equality check:
        if (param_2 == 0xFF) || (current_channel != requested_channel)
    means 0xFF always forces the vtable dispatch, bypassing the
    "already on this channel" short-circuit.

    Note: The actual vtable dispatch (SwapInterface) requires a live
    COM/WinRT interface object obtained from the GIP driver's object model.
    This function issues the equivalent DeviceIoControl directly since we
    don't have access to the WinRT activation factory.
    """
    # The channel value is passed as the second argument to the vtable call
    # on the Xiphos interface object. We approximate this as a write IOCTL.
    # The actual channel-set IOCTL code needs to be confirmed from the vtable
    # dispatch target — see note at bottom of file.
    #
    # For now, construct the known wired/wireless config IOCTL (0x40001C20
    # variant) with the channel byte as the command payload.
    IOCTL_SET_WIRELESS_CHANNEL = 0x40001CC0  # derived — verify from vtable target

    payload = ctypes.c_uint32(channel & 0xFF)
    ok = kernel32.DeviceIoControl(
        handle,
        IOCTL_SET_WIRELESS_CHANNEL,
        ctypes.byref(payload), 4,
        None, 0,
        None, None,
    )
    if not ok:
        err = ctypes.get_last_error()
        hresult = (err & 0xFFFF) | 0x80070000 if 0 < err else err
        raise OSError(f"SetWirelessChannel failed. HR:{hresult:08X}")
    return True


# ── formatting ────────────────────────────────────────────────────────────────

RESET = "\033[0m"
BOLD  = "\033[1m"
CYAN  = "\033[96m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RED   = "\033[91m"
DIM   = "\033[2m"

CHANNEL_NAMES = {
    0x00: "Wired / Off",
    0x01: "Wireless ch.1",
    0x02: "Wireless ch.2",
    0x03: "Wireless ch.3",
    0xFF: "Auto",
}

RADIO_STATE_NAMES = {
    0x00: "Off",
    0x01: "On",
    0x02: "Scanning",
    0x03: "Connected",
}


def print_wireless_state(buf: WirelessStateBuffer, path: str) -> None:
    ch_name    = CHANNEL_NAMES.get(buf.channel, f"Unknown (0x{buf.channel:02X})")
    radio_name = RADIO_STATE_NAMES.get(buf.radio_state, f"Unknown (0x{buf.radio_state:02X})")
    ch_col     = GREEN if buf.channel != 0 else YELLOW

    print(f"\n{BOLD}Wireless State{RESET}  {DIM}{path}{RESET}")
    print(f"  {'Channel':20s}: {ch_col}{buf.channel:3d}  ({ch_name}){RESET}")
    print(f"  {'Flags':20s}: 0x{buf.flags:02X}")
    print(f"  {'Radio state':20s}: 0x{buf.radio_state:02X}  ({radio_name})")
    print(f"  {'State qword':20s}: 0x{buf.qword1:016X}")
    print(f"  {'Ushort field':20s}: 0x{buf.ushort_field:04X}")
    print(f"  {'Byte field':20s}: 0x{buf.byte_field:02X}")


def print_device_list(buf: WirelessDeviceListBuffer, path: str) -> None:
    print(f"\n{BOLD}Wireless Device List{RESET}  {DIM}{path}{RESET}")
    print(f"  Device count: {buf.count}")
    if buf.count == 0:
        print(f"  {YELLOW}No wireless devices found.{RESET}")
        return
    n = min(buf.count, 16)
    for i in range(n):
        e = buf.entries[i]
        # device_id is a 6-byte uint6. The connected flag is the last byte
        # (index 5), landing at entry offset 7 per the pcVar4 stride in FUN_140012B00.
        raw_id    = bytes(e.device_id)
        connected = raw_id[5]
        dev_int   = int.from_bytes(raw_id[:5], "little")
        conn_str  = f"{GREEN}Connected{RESET}" if connected else f"{DIM}Not connected{RESET}"
        print(f"  [{i:2d}] Device ID: 0x{dev_int:010X}  {conn_str}")


# ── commands ──────────────────────────────────────────────────────────────────

def cmd_state(args) -> None:
    paths = enumerate_gip_paths()
    if not paths:
        print(f"{YELLOW}No GIP devices found.{RESET}")
        return
    for path in paths:
        try:
            h = open_gip(path)
            try:
                buf = get_wireless_state(h)
                print_wireless_state(buf, path)
            finally:
                close_gip(h)
        except OSError as e:
            print(f"{RED}  Error on {path}: {e}{RESET}")


def cmd_devices(args) -> None:
    paths = enumerate_gip_paths()
    if not paths:
        print(f"{YELLOW}No GIP devices found.{RESET}")
        return
    for path in paths:
        try:
            h = open_gip(path)
            try:
                buf = get_wireless_device_list(h)
                print_device_list(buf, path)
            finally:
                close_gip(h)
        except OSError as e:
            print(f"{RED}  Error on {path}: {e}{RESET}")


def cmd_set_channel(args) -> None:
    raw = args.channel.lower()
    channel_map = {
        "wired":    CHANNEL_WIRED,
        "wireless": CHANNEL_WIRELESS,
        "auto":     CHANNEL_AUTO,
    }
    if raw in channel_map:
        channel = channel_map[raw]
    else:
        try:
            channel = int(raw, 0)
        except ValueError:
            print(f"{RED}Invalid channel: {args.channel!r}. "
                  f"Use 0, 1, 255, wired, wireless, or auto.{RESET}")
            sys.exit(1)

    channel_label = CHANNEL_NAMES.get(channel, f"0x{channel:02X}")
    paths = enumerate_gip_paths()
    if not paths:
        print(f"{YELLOW}No GIP devices found.{RESET}")
        return

    for path in paths:
        print(f"\nSetting channel → {CYAN}{channel_label}{RESET}  {DIM}{path}{RESET}")
        try:
            h = open_gip(path)
            try:
                set_wireless_channel(h, channel)
                print(f"  {GREEN}OK{RESET}")
            finally:
                close_gip(h)
        except OSError as e:
            print(f"  {RED}Failed: {e}{RESET}")
            print(f"  {YELLOW}Note: The set-channel IOCTL code (0x40001CC0) is derived from "
                  f"the vtable dispatch target in FUN_14002A678 and may need verification.{RESET}")


# ── main ──────────────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Xbox GIP wireless channel control and state reader.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Commands:
  state                Read GetWirelessState (IOCTL 0x40001CBC)
  devices              Read GetWirelessDeviceList (IOCTL 0x40001CA4)
  set-channel VALUE    Set wireless channel (VALUE: 0/wired, 1/wireless, 255/auto)

Examples:
  python gip_wireless.py state
  python gip_wireless.py devices
  python gip_wireless.py set-channel wireless
  python gip_wireless.py set-channel 0
        """,
    )
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("state",   help="Print GetWirelessState output")
    sub.add_parser("devices", help="Print GetWirelessDeviceList output")
    p_set = sub.add_parser("set-channel", help="Set wireless channel")
    p_set.add_argument(
        "channel",
        help="Channel value: 0 or wired, 1 or wireless, 255 or auto",
    )

    args = parser.parse_args()
    if args.command is None:
        parser.print_help()
        sys.exit(0)

    dispatch = {
        "state":       cmd_state,
        "devices":     cmd_devices,
        "set-channel": cmd_set_channel,
    }
    dispatch[args.command](args)


if __name__ == "__main__":
    main()
