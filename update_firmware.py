import ctypes
import ctypes.wintypes as wt
import struct
import sys
import time

"""
update_firmware.py

Mirrors the logic in FUN_140001b2c / FUN_14000ddf0.
Requires running as NT AUTHORITY\SYSTEM to bypass the xboxAccessoryManagement UWP restriction.
"""

IOCTL_FW_UPDATE = 0x40001C34

class FwManifestHeader(ctypes.Structure):
    _pack_ = 1
    _fields_ = [
        ("magic", ctypes.c_char * 4),      # "rdhm"
        ("version", ctypes.c_uint32),      # 1
        ("file_size", ctypes.c_uint32),
        ("unknown1", ctypes.c_uint32),
        ("fw_major", ctypes.c_uint16),
        ("fw_minor", ctypes.c_uint16),
        ("fw_build", ctypes.c_uint16),
        ("fw_rev", ctypes.c_uint16),
        ("type_code", ctypes.c_uint32),
        ("num_components", ctypes.c_uint32),
        ("pad", ctypes.c_uint8 * 32),      # pads header to 64 bytes
    ]

class FwComponentHeader(ctypes.Structure):
    _pack_ = 1
    _fields_ = [
        ("component_id", ctypes.c_uint32),
        ("flags", ctypes.c_uint32),
        ("data_offset", ctypes.c_uint32),
        ("data_size", ctypes.c_uint32),
        ("chunk_size", ctypes.c_uint32),
        ("major", ctypes.c_uint16),
        ("minor", ctypes.c_uint16),
        ("build", ctypes.c_uint16),
        ("rev", ctypes.c_uint16),
        ("pad", ctypes.c_uint8 * 44),      # pads struct to 64 bytes
    ]

# The IOCTL buffer structure for 0x40001C34 used heavily in FUN_140003fec
class UpdateCommandBuffer(ctypes.Structure):
    _pack_ = 1
    _fields_ = [
        ("command", ctypes.c_uint32),     # 1=Prepare, 2=GetInfo/Write/End, 3=CheckHash, 4=Reset, 5=GetState
        ("subcommand", ctypes.c_uint32),  # Used for write (block offset), get_info, etc.
        ("data_size", ctypes.c_uint32),
        ("component_id", ctypes.c_uint32),
        ("data", ctypes.c_uint8 * 56),    # 72 bytes total - 16 header = 56 bytes payload
    ]

def open_gip_device(device_path: str) -> wt.HANDLE:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateFileW.restype = ctypes.c_void_p
    handle = kernel32.CreateFileW(
        device_path,
        0x80000000 | 0x40000000,
        1 | 2,
        None,
        3,
        0,
        None
    )
    if handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    return handle

def issue_command(handle: wt.HANDLE, cmd: int, subcmd: int, comp_id: int, payload: bytes) -> UpdateCommandBuffer:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.DeviceIoControl.argtypes = [ctypes.c_void_p, wt.DWORD, ctypes.c_void_p, wt.DWORD, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD), ctypes.c_void_p]

    buf = UpdateCommandBuffer()
    buf.command = cmd
    buf.subcommand = subcmd
    buf.component_id = comp_id
    
    if payload:
        buf.data_size = len(payload)
        ctypes.memmove(buf.data, payload, len(payload))
    else:
        buf.data_size = 0

    bytes_returned = wt.DWORD()
    success = kernel32.DeviceIoControl(
        handle,
        IOCTL_FW_UPDATE,
        ctypes.byref(buf),
        ctypes.sizeof(buf),
        ctypes.byref(buf),
        ctypes.sizeof(buf),
        ctypes.byref(bytes_returned),
        None
    )
    if not success:
        raise ctypes.WinError(ctypes.get_last_error())
    
    return buf

def update_firmware(device_path: str, manifest_path: str):
    print(f"Opening manifest: {manifest_path}")
    with open(manifest_path, "rb") as f:
        manifest_data = f.read()

    if manifest_data[:4] != b"rdhm":
        print("Invalid manifest magic!")
        return

    hdr = FwManifestHeader.from_buffer_copy(manifest_data[:64])
    print(f"Manifest Version: {hdr.fw_major}.{hdr.fw_minor}.{hdr.fw_build}.{hdr.fw_rev}")
    print(f"Components: {hdr.num_components}")

    components = []
    for i in range(hdr.num_components):
        offset = 64 + i * 64
        comp = FwComponentHeader.from_buffer_copy(manifest_data[offset:offset+64])
        components.append(comp)

    print(f"Opening device: {device_path}")
    try:
        handle = open_gip_device(device_path)
    except Exception as e:
        print(f"Failed to open device (Are you running as SYSTEM?): {e}")
        return

    try:
        # State 2: Send PrepareForUpdate
        print("Sending PrepareForUpdate...")
        # (Command 1 is PrepareForUpdate in FUN_140003fec)
        # We need to send the version struct of the firmware we want to flash.
        payload = struct.pack("<HHHH", hdr.fw_major, hdr.fw_minor, hdr.fw_build, hdr.fw_rev)
        try:
            resp = issue_command(handle, 1, 4, 0, payload)
        except OSError as e:
            print(f"PrepareForUpdate failed: {e}")
            return

        for comp in components:
            print(f"Updating Component ID: {comp.component_id}")
            
            # Simulated block write loop (State 0xE)
            # We would normally query hash, compare, and then send chunks if it didn't match.
            comp_data = manifest_data[comp.data_offset:comp.data_offset + comp.data_size]
            
            bytes_written = 0
            chunk_size = comp.chunk_size if comp.chunk_size > 0 else 56
            if chunk_size > 56:
                chunk_size = 56 # IOCTL max payload limit
                
            while bytes_written < comp.data_size:
                chunk = comp_data[bytes_written:bytes_written + chunk_size]
                
                # Send WRITE_BLOCK (Command 2, subcommand = bytes_written)
                try:
                    issue_command(handle, 2, bytes_written, comp.component_id, chunk)
                except OSError as e:
                    print(f"Failed to write block at offset {bytes_written}: {e}")
                    return
                    
                bytes_written += len(chunk)
                print(f"  Written {bytes_written}/{comp.data_size} bytes\r", end="")
            print("\n  Component update complete.")

        # State 0x10: CompleteUpdate
        print("Sending CompleteUpdate...")
        try:
            issue_command(handle, 2, 1, 0, b"") # subcommand 1 = complete?
        except OSError as e:
            print(f"CompleteUpdate failed: {e}")

        # State 0x13: Reset
        print("Sending Reset...")
        try:
            issue_command(handle, 4, 0, 0, b"")
        except OSError as e:
            print(f"Reset failed: {e}")

    finally:
        ctypes.WinDLL("kernel32").CloseHandle(handle)
        print("Update sequence finished.")

if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("Usage: psexec64 -s -i cmd.exe")
        print("       python update_firmware.py <device_path> <manifest.bin>")
        print("Example: python update_firmware.py \\\\.\\XboxGIP_Admin Official.Langley.Green.bin")
        sys.exit(1)
        
    update_firmware(sys.argv[1], sys.argv[2])
