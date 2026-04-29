import ctypes
import ctypes.wintypes as wt

"""
This script demonstrates how to read the accessory radio firmware version from a GIP (GameInput Protocol) device on Windows.
This was reverse-engineered from XiphosApp's function FUN_140026b98, which issues IOCTL 0x40001C20 to a GIP device handle.
"""


# ── constants ────────────────────────────────────────────────────────────────
IOCTL_GET_RADIO_VERSIONS = 0x40001C20
COMMAND_MAGIC            = 0xFA010217
INPUT_OUTPUT_SIZE        = 0x1C          # 28 bytes

# ── structures ───────────────────────────────────────────────────────────────
class RadioVersionBuffer(ctypes.Structure):
    """
    28-byte buffer used as both input and output for IOCTL 0x40001C20.

    Input:  command_magic must be set to 0xFA010217; remaining fields zeroed.
    Output: firmware and driver versions are populated in-place by the driver.

    Version components are u16; together they form major.minor.build.revision.
    """
    _pack_ = 1
    _fields_ = [
        ("command_magic", ctypes.c_uint32),   # 0x00 — must be 0xFA010217 on input
        ("fw_major",      ctypes.c_uint16),   # 0x04
        ("fw_minor",      ctypes.c_uint16),   # 0x06
        ("fw_build",      ctypes.c_uint16),   # 0x08
        ("fw_revision",   ctypes.c_uint16),   # 0x0A
        ("drv_major",     ctypes.c_uint16),   # 0x0C
        ("drv_minor",     ctypes.c_uint16),   # 0x0E
        ("drv_build",     ctypes.c_uint16),   # 0x10
        ("drv_revision",  ctypes.c_uint16),   # 0x12
        ("_padding",      ctypes.c_uint32),   # 0x14 — rounds to 0x18 = 24 bytes
        ("_padding2",     ctypes.c_uint32),   # 0x18 — reaches 0x1C = 28 bytes
    ]

assert ctypes.sizeof(RadioVersionBuffer) == INPUT_OUTPUT_SIZE, \
    f"Buffer size mismatch: {ctypes.sizeof(RadioVersionBuffer)} != {INPUT_OUTPUT_SIZE}"

# ── ctypes signatures ─────────────────────────────────────────────────────────
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
kernel32.CreateFileW.restype = ctypes.c_void_p
kernel32.CreateFileW.argtypes = [ctypes.c_wchar_p, wt.DWORD, wt.DWORD, ctypes.c_void_p, wt.DWORD, wt.DWORD, ctypes.c_void_p]

kernel32.DeviceIoControl.restype = wt.BOOL
kernel32.DeviceIoControl.argtypes = [ctypes.c_void_p, wt.DWORD, ctypes.c_void_p, wt.DWORD, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD), ctypes.c_void_p]

kernel32.CloseHandle.restype = wt.BOOL
kernel32.CloseHandle.argtypes = [ctypes.c_void_p]


def open_gip_device(device_path: str) -> wt.HANDLE:
    """
    Open a GIP (GameInput Protocol) device by its Win32 device path.
    Raises OSError on failure.

    Typical path format:
        \\\\?\\HID#VID_045E&PID_xxxx&...
    or the symbolic link used by the original tool via FUN_140026f40.
    """

    GENERIC_READ  = 0x80000000
    GENERIC_WRITE = 0x40000000
    FILE_SHARE_READ  = 0x00000001
    FILE_SHARE_WRITE = 0x00000002
    OPEN_EXISTING = 3
    INVALID_HANDLE_VALUE = wt.HANDLE(-1).value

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
        raise ctypes.WinError(ctypes.get_last_error())
    return handle


def get_acc_radio_fw_and_driver_version(device_handle: wt.HANDLE) -> dict:
    """
    Issue IOCTL 0x40001C20 to read the accessory radio firmware and driver
    versions from a GIP device handle.

    Mirrors FUN_140026b98 exactly:
      - Prepares a 28-byte buffer with command magic 0xFA010217
      - Issues DeviceIoControl in-place (same buffer for input and output)
      - Parses two four-component version numbers out of the response

    Returns:
        {
            "firmware": (major, minor, build, revision),
            "driver":   (major, minor, build, revision),
        }

    Raises:
        OSError on DeviceIoControl failure.
    """

    buf = RadioVersionBuffer()
    buf.command_magic = COMMAND_MAGIC

    success = kernel32.DeviceIoControl(
        device_handle,
        IOCTL_GET_RADIO_VERSIONS,
        ctypes.byref(buf),          # lpInBuffer
        INPUT_OUTPUT_SIZE,          # nInBufferSize
        ctypes.byref(buf),          # lpOutBuffer  (in-place, same as original)
        INPUT_OUTPUT_SIZE,          # nOutBufferSize
        None,                       # lpBytesReturned (NULL, as in original)
        None,                       # lpOverlapped   (NULL, synchronous)
    )
    if not success:
        raise ctypes.WinError(ctypes.get_last_error())

    fw  = (buf.fw_major,  buf.fw_minor,  buf.fw_build,  buf.fw_revision)
    drv = (buf.drv_major, buf.drv_minor, buf.drv_build, buf.drv_revision)

    return {"firmware": fw, "driver": drv}


def fmt_version(v: tuple) -> str:
    return "%u.%u.%u.%u" % v


# ── example usage ─────────────────────────────────────────────────────────────
if __name__ == "__main__":
    # Replace with the actual device path for your GIP/Xbox accessory device.
    # You can enumerate candidate paths with SetupDiGetDeviceInterfaceDetail or
    # by looking at the interface GUID the original tool uses in FUN_140026f40.
    DEVICE_PATH = input("Enter the GIP device path (e.g. \\\\?\\HID#VID_045E&PID_xxxx&...): ")

    handle = open_gip_device(DEVICE_PATH)
    try:
        versions = get_acc_radio_fw_and_driver_version(handle)
    finally:
        ctypes.WinDLL("kernel32").CloseHandle(handle)

    print(f"Accessory Radio Firmware Version: {fmt_version(versions['firmware'])}")
    print(f"Accessory Radio Driver Version:   {fmt_version(versions['driver'])}")