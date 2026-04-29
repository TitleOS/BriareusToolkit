import ctypes
import ctypes.wintypes as wt
import struct
import sys

"""
get_controller_stats.py

Mirrors the logic in FUN_140012a04, FUN_140026eb4, and FUN_140029bd4.
Sends IOCTL 0x40001CC8 to read Phoenix and Dragon stats for paired wireless controllers.
"""

IOCTL_GET_WIRELESS_DEVICE_LIST = 0x40001CA4
IOCTL_GET_DEVICE_STATS         = 0x40001CC8

class WirelessDeviceEntry(ctypes.Structure):
    _pack_ = 1
    _fields_ = [
        ("device_id", ctypes.c_uint8 * 8),
    ]

class WirelessDeviceListBuffer(ctypes.Structure):
    _pack_ = 1
    _fields_ = [
        ("count", ctypes.c_uint16),
        ("entries", WirelessDeviceEntry * 16),
    ]

WIRELESS_DEVICE_LIST_SIZE = 130
STATS_BUFFER_SIZE         = 0xbe24

# ── setupapi / kernel32 ───────────────────────────────────────────────────────
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
setupapi = ctypes.WinDLL("setupapi", use_last_error=True)

class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wt.DWORD),
        ("Data2", wt.WORD),
        ("Data3", wt.WORD),
        ("Data4", ctypes.c_uint8 * 8),
    ]

class SP_DEVICE_INTERFACE_DATA(ctypes.Structure):
    _fields_ = [("cbSize", wt.DWORD), ("InterfaceClassGuid", GUID), ("Flags", wt.DWORD), ("Reserved", ctypes.POINTER(ctypes.c_ulong))]

class SP_DEVICE_INTERFACE_DETAIL_DATA_W(ctypes.Structure):
    _fields_ = [("cbSize", wt.DWORD), ("DevicePath", ctypes.c_wchar * 1)]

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

def parse_guid(guid_str: str) -> GUID:
    import re
    m = re.fullmatch(r"\{([0-9A-Fa-f]{8})-([0-9A-Fa-f]{4})-([0-9A-Fa-f]{4})-([0-9A-Fa-f]{2})([0-9A-Fa-f]{2})-([0-9A-Fa-f]{12})\}", guid_str)
    d1, d2, d3 = int(m.group(1), 16), int(m.group(2), 16), int(m.group(3), 16)
    tail = bytes.fromhex(m.group(4) + m.group(5) + m.group(6))
    g = GUID()
    g.Data1, g.Data2, g.Data3 = d1, d2, d3
    for i, b in enumerate(tail): g.Data4[i] = b
    return g

def enumerate_gip_paths() -> list[str]:
    guid = parse_guid("{000A1D3B-5C21-4B0D-9E4A-EF4E76382A5E}")
    hdev = setupapi.SetupDiGetClassDevsW(ctypes.byref(guid), None, None, 0x12)
    paths = []
    if hdev == ctypes.c_void_p(-1).value: return [r"\\.\XboxGIP_Admin"]
    
    iface_data = SP_DEVICE_INTERFACE_DATA()
    iface_data.cbSize = ctypes.sizeof(SP_DEVICE_INTERFACE_DATA)
    idx = 0
    try:
        while setupapi.SetupDiEnumDeviceInterfaces(hdev, None, ctypes.byref(guid), idx, ctypes.byref(iface_data)):
            required = wt.DWORD(0)
            setupapi.SetupDiGetDeviceInterfaceDetailW(hdev, ctypes.byref(iface_data), None, 0, ctypes.byref(required), None)
            buf = ctypes.create_string_buffer(required.value)
            detail = ctypes.cast(buf, ctypes.POINTER(SP_DEVICE_INTERFACE_DETAIL_DATA_W))
            import struct as _struct
            detail.contents.cbSize = 8 if _struct.calcsize("P") == 8 else 5
            if setupapi.SetupDiGetDeviceInterfaceDetailW(hdev, ctypes.byref(iface_data), detail, required, None, None):
                paths.append(ctypes.wstring_at(ctypes.addressof(buf) + 4))
            idx += 1
    finally:
        setupapi.SetupDiDestroyDeviceInfoList(hdev)
    if not paths:
        paths.append(r"\\.\XboxGIP_Admin")
    return paths

def open_gip(path: str):
    h = kernel32.CreateFileW(path, 0x80000000 | 0x40000000, 1 | 2, None, 3, 0, None)
    if h == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    return h

def close_gip(h):
    kernel32.CloseHandle(h)

def print_stats(device_id_int: int, out_buf: bytes):
    def u32(offset): return struct.unpack_from("<I", out_buf, offset)[0]
    def s32(offset): return struct.unpack_from("<i", out_buf, offset)[0]

    # Phoenix Stats (format lines extracted directly from FUN_140029bd4)
    print(f"Phoenix Stats: {device_id_int:016X}: 0: P_Tx_Total: {u32(4)} P_Tx_Controller: {u32(8)} P_Tx_Command: {u32(12)} P_Tx_Audio: {u32(16)} P_Tx_Media: {u32(20)} P_Tx_NULL: {u32(24)} P_Tx_Management: {u32(28)}")
    print(f"Phoenix Stats: {device_id_int:016X}: 1: P_Fail_HW_Controller: {u32(32)} P_Fail_HW_Audio: {u32(36)} P_Fail_HW_Media: {u32(40)} P_Fail_SW_Controller: {u32(44)} P_Fail_SW_Command: {u32(48)} P_Fail_SW_Audio: {u32(52)}")
    print(f"Phoenix Stats: {device_id_int:016X}: 2: P_Fail_SW_Media: {u32(60)} P_Retry_1: {u32(64)} P_Retry_2: {u32(68)} P_Retry_N: {u32(72)} P_Retry_NULL: {u32(76)} P_Rx_Total: {u32(80)} P_Rx_Controller1: {u32(84)}")
    print(f"Phoenix Stats: {device_id_int:016X}: 3: P_Rx_Controller2: {u32(88)} P_Rx_Command: {u32(92)} P_Rx_Audio: {u32(96)} P_Rx_Media: {u32(100)} P_Rx_NULL: {u32(104)} P_Duplicate: {u32(108)} P_FCS_Error: {u32(112)}")
    print(f"Phoenix Stats: {device_id_int:016X}: 4: P_Encrypt_Error: {u32(116)} P_Latency_Controller: {u32(120)} P_Latency_Command: {u32(124)} P_Latency_Audio: {u32(128)} P_Latency_Media: {u32(132)} P_Buffer_Controller: {u32(136)}")
    print(f"Phoenix Stats: {device_id_int:016X}: 5: P_Buffer_Command: {u32(172)} P_Buffer_Audio: {u32(176)} P_Buffer_Overflow: {u32(180)} P_Avg_RSSI: {s32(184)} P_Var_RSSI: {s32(188)} P_Avg_Noise: {s32(192)} P_Var_Noise: {s32(196)}")
    print(f"Phoenix Stats: {device_id_int:016X}: 6: P_Avg_Burst: {u32(200)} P_Var_Burst: {u32(204)} P_Utilization_Total: {u32(208)} P_Utilization_Device: {u32(212)} P_Devices: {u32(216)} P_Ser_ReDiscovery: {u32(220)} P_Cont_Delay_Msg: {u32(224)}")

    # Dragon Stats (format lines extracted directly from FUN_140029bd4)
    print(f"Dragon Stats: {device_id_int:016X}: 0: D_Tx_Total: {u32(228)} D_Tx_Controller1: {u32(232)} D_Tx_Command: {u32(236)} D_Tx_Audio: {u32(240)} D_Tx_NULL: {u32(244)} D_Tx_Management: {u32(248)}")
    print(f"Dragon Stats: {device_id_int:016X}: 1: D_Fail_HW_Controller1: {u32(260)} D_Fail_HW_Command: {u32(264)} D_Fail_HW_Audio: {u32(268)} D_Fail_SW_Controller1: {u32(272)} D_Fail_SW_Command: {u32(276)} D_Fail_SW_Audio: {u32(280)}")
    print(f"Dragon Stats: {device_id_int:016X}: 2: D_Retry_1: {u32(300)} D_Retry_2: {u32(304)} D_Retry_N: {u32(308)} D_Retry_NULL: {u32(312)} D_Rx_Total: {u32(316)} D_Rx_Controller: {u32(320)} D_Rx_Command: {u32(324)}")
    print(f"Dragon Stats: {device_id_int:016X}: 3: D_Rx_Audio: {u32(328)} D_Rx_NULL: {u32(332)} D_Duplicate: {u32(336)} D_Encrypt_Error: {u32(340)} D_Avg_RSSI: {s32(344)} D_Avg_Cont_Delay: {u32(348)} D_Ser_ReDiscovery: {u32(352)}")


def main():
    paths = enumerate_gip_paths()
    if not paths:
        print("No GIP paths found.")
        return

    for path in paths:
        print(f"\nQuerying {path} ...")
        try:
            h = open_gip(path)
        except OSError as e:
            print(f"  Failed to open handle (try running as SYSTEM): {e}")
            continue

        try:
            # 1. Get Device List
            buf_list = WirelessDeviceListBuffer()
            ctypes.memset(ctypes.byref(buf_list), 0, WIRELESS_DEVICE_LIST_SIZE)
            ok = kernel32.DeviceIoControl(h, IOCTL_GET_WIRELESS_DEVICE_LIST, None, 0, ctypes.byref(buf_list), WIRELESS_DEVICE_LIST_SIZE, None, None)
            if not ok:
                print("  Failed to get wireless device list.")
                continue
            
            if buf_list.count == 0:
                print("  No controllers connected.")
                continue

            # 2. Extract available controllers
            n = min(buf_list.count, 16)
            controllers = []
            for i in range(n):
                dev_id_bytes = bytes(buf_list.entries[i].device_id)
                # The entry is 8 bytes, but the device ID is only the first 6 bytes (the MAC address).
                dev_id_int = int.from_bytes(dev_id_bytes[:6], "little")
                controllers.append(dev_id_int)
                
            print(f"\nFound {len(controllers)} connected controller(s):")
            for idx, dev_id in enumerate(controllers):
                print(f"  [{idx + 1}] Device ID: 0x{dev_id:012X}")
                
            # 3. Prompt user for selection
            while True:
                try:
                    choice = input(f"\nSelect a controller (1-{len(controllers)}) or 'q' to quit: ").strip().lower()
                    if choice == 'q':
                        return
                    choice_idx = int(choice) - 1
                    if 0 <= choice_idx < len(controllers):
                        selected_dev_id = controllers[choice_idx]
                        break
                    else:
                        print("Invalid selection.")
                except ValueError:
                    print("Please enter a valid number.")
                    
            print(f"\nFetching Stats for Device ID: 0x{selected_dev_id:012X}")
            
            # Input buffer is the 8-byte padded device ID (zero-padded)
            in_buf = struct.pack("<Q", selected_dev_id)
            # Output buffer is very large in original code: 0xBE24 (48676 bytes)
            out_buf = ctypes.create_string_buffer(STATS_BUFFER_SIZE)
            
            ok = kernel32.DeviceIoControl(h, IOCTL_GET_DEVICE_STATS, in_buf, len(in_buf), out_buf, STATS_BUFFER_SIZE, None, None)
            if not ok:
                err = ctypes.get_last_error()
                print(f"  Failed to get stats for device. WinError {err}")
                continue
            
            print_stats(selected_dev_id, out_buf.raw)

        finally:
            close_gip(h)

if __name__ == "__main__":
    main()
