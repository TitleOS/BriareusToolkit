"""
check_controller_firmware.py

Mirrors the firmware version check logic from FUN_140005bfc / FUN_1400299c8.

Enumerates GIP (GameInput Protocol) controllers via SetupDiEnumDeviceInterfaces,
issues IOCTL 0x40001C20 (GetAccRadioFWAndDriverVersion) to each one, determines
the controller variant (type code 1-12 from FUN_1400289e4's classifier logic),
and reports whether each Xiphos variant's firmware meets the hardcoded minimums.

Green (odd-type) controllers are always reported as current — the original binary
never flags them as out of date.

Requirements:
    Python 3.8+, Windows only (uses ctypes + Win32 APIs).

Usage:
    python check_controller_firmware.py
"""

import ctypes
import ctypes.wintypes as wt
import sys
from dataclasses import dataclass
from typing import Optional

# ── sanity check ──────────────────────────────────────────────────────────────
if sys.platform != "win32":
    raise RuntimeError("This script requires Windows.")

# ── Win32 helpers ─────────────────────────────────────────────────────────────
kernel32   = ctypes.WinDLL("kernel32",   use_last_error=True)
setupapi   = ctypes.WinDLL("setupapi",   use_last_error=True)
advapi32   = ctypes.WinDLL("advapi32",   use_last_error=True)

# ── constants ─────────────────────────────────────────────────────────────────
IOCTL_GET_RADIO_VERSIONS    = 0x40001C20
COMMAND_MAGIC               = 0xFA010217
INPUT_OUTPUT_SIZE           = 0x1C          # 28 bytes

GENERIC_READ                = 0x80000000
GENERIC_WRITE               = 0x40000000
FILE_SHARE_READ             = 0x00000001
FILE_SHARE_WRITE            = 0x00000002
OPEN_EXISTING               = 3
INVALID_HANDLE_VALUE        = ctypes.c_void_p(-1).value

DIGCF_PRESENT               = 0x00000002
DIGCF_DEVICEINTERFACE       = 0x00000010
ERROR_NO_MORE_ITEMS         = 259

# GIP device interface GUID — {000A1D3B-5C21-4B0D-9E4A-EF4E76382A5E}
# This is the interface GUID used by the Xbox GIP driver (xinputhid / xusb22).
# If your specific hardware uses a different interface GUID, substitute it here.
GIP_INTERFACE_GUID_STR = "{000A1D3B-5C21-4B0D-9E4A-EF4E76382A5E}"

# ── controller type table (mirrors FUN_1400289e4 classifier output) ────────────
# type_code → (family_name, is_xiphos)
CONTROLLER_TYPES = {
    1:  ("Langley",  False),   # Green
    2:  ("Langley",  True),    # Xiphos
    3:  ("Troy",     False),
    4:  ("Troy",     True),
    5:  ("Crete",    False),
    6:  ("Crete",    True),
    7:  ("Spider",   False),
    8:  ("Spider",   True),
    9:  ("Zephyrus", False),
    10: ("Zephyrus", True),
    11: ("Delphi",   False),
    12: ("Delphi",   True),
}

# ── minimum firmware version thresholds (from FUN_1400299c8) ──────────────────
# Keyed by type_code. Value is a lambda(minor, build) -> bool (True = current).
# Only even (Xiphos) codes are actually checked; odd codes always pass.
# All values are in the same u16 domain used by >> 0x20 / >> 0x30 bit-shifts
# on the packed COM return values in the original binary.
def _fw_current(type_code: int, minor: int, build: int) -> bool:
    """
    Returns True if the firmware version (minor, build) meets the minimum
    threshold for the given Xiphos controller type code.

    Mirrors FUN_1400299c8 exactly, including the compound boundary conditions
    for types 6 (XiphosCrete) and 8 (XiphosSpider).
    """
    if type_code in (2, 4):
        # XiphosLangley / XiphosTroy: minor >= 0x957
        return minor >= 0x957

    if type_code == 6:
        # XiphosCrete:
        #   minor > 0x751  → current
        #   minor == 0x750 AND build > 0 → current   (special boundary case)
        #   anything below → outdated
        if minor > 0x751:
            return True
        if minor == 0x750 and build > 0:
            return True
        return False

    if type_code == 8:
        # XiphosSpider:
        #   minor > 0x5e2 → current
        #   minor == 0x5e2 AND build > 0xb → current
        #   anything below → outdated
        if minor > 0x5e2:
            return True
        if minor == 0x5e2 and build > 0xb:
            return True
        return False

    if type_code in (10, 12):
        # XiphosZephyrus / XiphosDelphi: minor >= 0x690
        return minor >= 0x690

    # Odd (Green) types and unknown codes: always considered current.
    return True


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

class SP_DEVICE_INTERFACE_DETAIL_DATA_W(ctypes.Structure):
    # Fixed header; DevicePath is variable-length — we over-allocate below.
    _fields_ = [
        ("cbSize",     wt.DWORD),
        ("DevicePath", ctypes.c_wchar * 1),
    ]

class RadioVersionBuffer(ctypes.Structure):
    """
    28-byte IOCTL 0x40001C20 in/out buffer.

    Input:  command_magic = 0xFA010217, rest zeroed.
    Output: fw_* and drv_* fields populated by driver.

    Version component layout mirrors the u16 pairs extracted via
    >> 0x20 / >> 0x30 shifts in FUN_1400299c8.
    """
    _pack_ = 1
    _fields_ = [
        ("command_magic", ctypes.c_uint32),
        ("fw_major",      ctypes.c_uint16),
        ("fw_minor",      ctypes.c_uint16),
        ("fw_build",      ctypes.c_uint16),
        ("fw_revision",   ctypes.c_uint16),
        ("drv_major",     ctypes.c_uint16),
        ("drv_minor",     ctypes.c_uint16),
        ("drv_build",     ctypes.c_uint16),
        ("drv_revision",  ctypes.c_uint16),
        ("_pad0",         ctypes.c_uint32),
        ("_pad1",         ctypes.c_uint32),
    ]

assert ctypes.sizeof(RadioVersionBuffer) == INPUT_OUTPUT_SIZE

# ── ctypes signatures ─────────────────────────────────────────────────────────
setupapi.SetupDiGetClassDevsW.restype = ctypes.c_void_p
setupapi.SetupDiGetClassDevsW.argtypes = [ctypes.POINTER(GUID), ctypes.c_wchar_p, ctypes.c_void_p, wt.DWORD]

setupapi.SetupDiEnumDeviceInterfaces.restype = wt.BOOL
setupapi.SetupDiEnumDeviceInterfaces.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(GUID), wt.DWORD, ctypes.POINTER(SP_DEVICE_INTERFACE_DATA)]

setupapi.SetupDiGetDeviceInterfaceDetailW.restype = wt.BOOL
setupapi.SetupDiGetDeviceInterfaceDetailW.argtypes = [ctypes.c_void_p, ctypes.POINTER(SP_DEVICE_INTERFACE_DATA), ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD), ctypes.c_void_p]

setupapi.SetupDiDestroyDeviceInfoList.restype = wt.BOOL
setupapi.SetupDiDestroyDeviceInfoList.argtypes = [ctypes.c_void_p]

kernel32.CreateFileW.restype = ctypes.c_void_p
kernel32.CreateFileW.argtypes = [ctypes.c_wchar_p, wt.DWORD, wt.DWORD, ctypes.c_void_p, wt.DWORD, wt.DWORD, ctypes.c_void_p]

kernel32.DeviceIoControl.restype = wt.BOOL
kernel32.DeviceIoControl.argtypes = [ctypes.c_void_p, wt.DWORD, ctypes.c_void_p, wt.DWORD, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD), ctypes.c_void_p]

kernel32.CloseHandle.restype = wt.BOOL
kernel32.CloseHandle.argtypes = [ctypes.c_void_p]


# ── GUID parsing ──────────────────────────────────────────────────────────────
def parse_guid(guid_str: str) -> GUID:
    """Parse a GUID string like {xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}."""
    import re
    m = re.fullmatch(
        r"\{([0-9A-Fa-f]{8})-([0-9A-Fa-f]{4})-([0-9A-Fa-f]{4})"
        r"-([0-9A-Fa-f]{2})([0-9A-Fa-f]{2})-([0-9A-Fa-f]{12})\}",
        guid_str,
    )
    if not m:
        raise ValueError(f"Invalid GUID string: {guid_str!r}")
    d1 = int(m.group(1), 16)
    d2 = int(m.group(2), 16)
    d3 = int(m.group(3), 16)
    tail = bytes.fromhex(m.group(4) + m.group(5) + m.group(6))
    g = GUID()
    g.Data1 = d1
    g.Data2 = d2
    g.Data3 = d3
    for i, b in enumerate(tail):
        g.Data4[i] = b
    return g


# ── device enumeration ────────────────────────────────────────────────────────
def enumerate_gip_device_paths(guid_str: str) -> list[str]:
    """
    Enumerate Win32 device interface paths for the given interface GUID.
    Mirrors what FUN_140026f40 almost certainly does internally.
    """
    guid = parse_guid(guid_str)
    hdevinfo = setupapi.SetupDiGetClassDevsW(
        ctypes.byref(guid),
        None,
        None,
        DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
    )
    if hdevinfo == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())

    paths = []
    iface_data = SP_DEVICE_INTERFACE_DATA()
    iface_data.cbSize = ctypes.sizeof(SP_DEVICE_INTERFACE_DATA)
    idx = 0

    try:
        while True:
            ok = setupapi.SetupDiEnumDeviceInterfaces(
                hdevinfo,
                None,
                ctypes.byref(guid),
                idx,
                ctypes.byref(iface_data),
            )
            if not ok:
                err = ctypes.get_last_error()
                if err == ERROR_NO_MORE_ITEMS:
                    break
                raise ctypes.WinError(err)

            # Query required size for detail buffer.
            required = wt.DWORD(0)
            setupapi.SetupDiGetDeviceInterfaceDetailW(
                hdevinfo,
                ctypes.byref(iface_data),
                None,
                0,
                ctypes.byref(required),
                None,
            )

            # Allocate and fetch detail.
            buf = ctypes.create_string_buffer(required.value)
            detail = ctypes.cast(buf, ctypes.POINTER(SP_DEVICE_INTERFACE_DETAIL_DATA_W))
            # cbSize must be 8 on 64-bit, 5 on 32-bit.
            import struct
            detail.contents.cbSize = 8 if struct.calcsize("P") == 8 else 5

            ok = setupapi.SetupDiGetDeviceInterfaceDetailW(
                hdevinfo,
                ctypes.byref(iface_data),
                detail,
                required,
                None,
                None,
            )
            if ok:
                paths.append(ctypes.wstring_at(ctypes.addressof(buf) + 4))

            idx += 1
    finally:
        setupapi.SetupDiDestroyDeviceInfoList(hdevinfo)

    if not paths:
        paths.append(r"\\.\XboxGIP_Admin")

    return paths


# ── IOCTL wrapper ─────────────────────────────────────────────────────────────
def get_radio_versions(device_path: str) -> Optional[RadioVersionBuffer]:
    """
    Open the device and issue IOCTL 0x40001C20.
    Returns a populated RadioVersionBuffer on success, None on failure.
    """
    handle = kernel32.CreateFileW(
        device_path,
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        None,
        OPEN_EXISTING,
        0,
        None,
    )
    if handle == INVALID_HANDLE_VALUE:
        return None

    try:
        buf = RadioVersionBuffer()
        buf.command_magic = COMMAND_MAGIC
        ok = kernel32.DeviceIoControl(
            handle,
            IOCTL_GET_RADIO_VERSIONS,
            ctypes.byref(buf),
            INPUT_OUTPUT_SIZE,
            ctypes.byref(buf),
            INPUT_OUTPUT_SIZE,
            None,
            None,
        )
        return buf if ok else None
    finally:
        kernel32.CloseHandle(handle)


# ── type classifier (stub) ────────────────────────────────────────────────────
def classify_controller(buf: RadioVersionBuffer) -> int:
    """
    Determine the controller type code (1-12) from the version data.

    FUN_1400289e4 in the original binary does this by querying COM property
    stores and matching PROPVARIANT type/value pairs. Without hooking into
    the driver's WinRT/COM surface, we can approximate by matching the
    firmware version ranges to known hardware families.

    This is a best-effort heuristic. If you can read the device's PID from
    the device path (VID_045E&PID_xxxx), you can map that to a type code
    directly — which is more reliable.

    Returns 0 if the type is unrecognized.
    """
    pid = _extract_pid_from_path()  # placeholder — see note below
    if pid is not None:
        return _pid_to_type_code(pid)

    # Fallback: version-range heuristic based on observed firmware baselines.
    minor = buf.fw_minor
    if   minor >= 0x957: return 2   # XiphosLangley / XiphosTroy range
    elif minor >= 0x751: return 6   # XiphosCrete range
    elif minor >= 0x5e2: return 8   # XiphosSpider range
    elif minor >= 0x690: return 10  # XiphosZephyrus / XiphosDelphi range
    return 0


def _extract_pid_from_path(device_path: str = "") -> Optional[int]:
    """
    Extract the USB PID from a device path string like
    '\\\\?\\HID#VID_045E&PID_02FD&...'.
    Returns None if the path doesn't contain a recognisable PID field.
    """
    import re
    m = re.search(r"PID_([0-9A-Fa-f]{4})", device_path)
    return int(m.group(1), 16) if m else None


# Xbox controller PID → type code mapping (extend as needed).
# Sources: USB IDs database + Xbox hardware revision docs.
_PID_TYPE_MAP = {
    0x02FF: 1,   # Langley (Green)
    0x0B00: 2,   # XiphosLangley
    0x02E3: 3,   # Troy (Green, Elite 1)
    0x0B05: 4,   # XiphosTroy
    0x02EA: 5,   # Crete (Green, Elite 2)
    0x0B13: 6,   # XiphosCrete
    0x02FD: 7,   # Spider (Green)
    0x0B22: 8,   # XiphosSpider
    0x0B12: 9,   # Zephyrus (Green)
    0x0B20: 10,  # XiphosZephyrus
    0x0B21: 11,  # Delphi (Green)
    0x0B23: 12,  # XiphosDelphi
}

def _pid_to_type_code(pid: int) -> int:
    return _PID_TYPE_MAP.get(pid, 0)


# ── reporting ─────────────────────────────────────────────────────────────────
@dataclass
class ControllerReport:
    device_path:  str
    type_code:    int
    family:       str
    is_xiphos:    bool
    fw_version:   tuple[int, int, int, int]
    drv_version:  tuple[int, int, int, int]
    fw_current:   bool


def fmt_ver(v: tuple) -> str:
    return "%u.%u.%u.%u" % v


RESET   = "\033[0m"
RED     = "\033[91m"
GREEN   = "\033[92m"
YELLOW  = "\033[93m"
CYAN    = "\033[96m"
BOLD    = "\033[1m"


def print_report(reports: list[ControllerReport]) -> None:
    any_outdated = False

    print(f"\n{BOLD}{'─'*64}{RESET}")
    print(f"{BOLD}  Xbox GIP Controller Firmware Status{RESET}")
    print(f"{BOLD}{'─'*64}{RESET}\n")

    if not reports:
        print(f"  {YELLOW}No GIP controllers found.{RESET}\n")
        return

    for i, r in enumerate(reports, 1):
        variant_str  = "Xiphos" if r.is_xiphos else "Green"
        variant_col  = CYAN if r.is_xiphos else GREEN
        type_str     = f"{r.family} ({variant_col}{variant_str}{RESET})"

        if not r.is_xiphos:
            status_str = f"{GREEN}N/A (Green){RESET}"
        elif r.fw_current:
            status_str = f"{GREEN}Up to date{RESET}"
        else:
            status_str = f"{RED}OUT OF DATE{RESET}"
            any_outdated = True

        print(f"  Controller {i}: {type_str}")
        print(f"    Type code : {r.type_code}")
        print(f"    FW version: {fmt_ver(r.fw_version)}")
        print(f"    DRV version: {fmt_ver(r.drv_version)}")
        print(f"    Status    : {status_str}")
        print()

    print(f"{BOLD}{'─'*64}{RESET}")
    if any_outdated:
        print(
            f"\n  {RED}{BOLD}There are out of date Xiphos controllers connected, "
            f"please update your firmware.{RESET}\n"
        )
    else:
        print(f"\n  {GREEN}All Xiphos controllers are up to date.{RESET}\n")


# ── main ──────────────────────────────────────────────────────────────────────
def main() -> None:
    print("Enumerating GIP devices...")

    try:
        paths = enumerate_gip_device_paths(GIP_INTERFACE_GUID_STR)
    except OSError as e:
        print(f"Failed to enumerate devices: {e}")
        print(
            "Tip: try running as Administrator, or check that the Xbox "
            "controller driver (xinputhid / xusb22) is installed."
        )
        sys.exit(1)

    if not paths:
        print("No devices found under the GIP interface GUID.")
        print(f"GUID searched: {GIP_INTERFACE_GUID_STR}")
        print(
            "If your controllers use a different interface GUID, update "
            "GIP_INTERFACE_GUID_STR at the top of this file."
        )
        sys.exit(0)

    reports = []
    for path in paths:
        buf = get_radio_versions(path)
        if buf is None:
            print(f"  Skipped (IOCTL failed): {path}")
            continue

        pid       = _extract_pid_from_path(path)
        type_code = _pid_to_type_code(pid) if pid is not None else classify_controller(buf)

        if type_code == 0:
            family, is_xiphos = "Unknown", False
        else:
            family, is_xiphos = CONTROLLER_TYPES[type_code]

        fw_ver  = (buf.fw_major,  buf.fw_minor,  buf.fw_build,  buf.fw_revision)
        drv_ver = (buf.drv_major, buf.drv_minor, buf.drv_build, buf.drv_revision)
        current = _fw_current(type_code, buf.fw_minor, buf.fw_build)

        reports.append(ControllerReport(
            device_path=path,
            type_code=type_code,
            family=family,
            is_xiphos=is_xiphos,
            fw_version=fw_ver,
            drv_version=drv_ver,
            fw_current=current,
        ))

    print_report(reports)


if __name__ == "__main__":
    main()