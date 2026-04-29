import ctypes
import sys

class FwManifestHeader(ctypes.Structure):
    _pack_ = 1
    _fields_ = [
        ("magic", ctypes.c_char * 4),      # "rdhm"
        ("version", ctypes.c_uint32),
        ("file_size", ctypes.c_uint32),
        ("unknown1", ctypes.c_uint32),
        ("fw_major", ctypes.c_uint16),
        ("fw_minor", ctypes.c_uint16),
        ("fw_build", ctypes.c_uint16),
        ("fw_rev", ctypes.c_uint16),
        ("type_code", ctypes.c_uint32),
        ("num_components", ctypes.c_uint32),
        ("pad", ctypes.c_uint8 * 32),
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
        #("pad", ctypes.c_uint8 * 44),
    ]

def parse_manifest(filepath):
    try:
        with open(filepath, 'rb') as f:
            data = f.read()
    except OSError as e:
        print(f"Error opening file: {e}")
        return

    if len(data) < 64 or data[:4] != b"rdhm":
        print("Invalid or unrecognized firmware manifest file. Expected 'rdhm' magic.")
        return

    hdr = FwManifestHeader.from_buffer_copy(data[:64])
    print("=" * 60)
    print(f"Manifest File: {filepath}")
    print("=" * 60)
    print(f"Magic:                {hdr.magic.decode('ascii')}")
    print(f"Version:              {hdr.version}")
    print(f"Total File Size:      {hdr.file_size} bytes")
    print(f"Unknown1:             {hdr.unknown1}")
    print(f"Firmware Version:     {hdr.fw_major}.{hdr.fw_minor}.{hdr.fw_build}.{hdr.fw_rev}")
    print(f"Type Code:            {hdr.type_code}")
    print(f"Number of Components: {hdr.num_components}")
    print("-" * 60)

    for i in range(hdr.num_components):
        offset = 64 + i * 64
        if offset + 64 > len(data):
            print(f"Warning: Unexpected EOF reading component {i+1}")
            break
            
        comp = FwComponentHeader.from_buffer_copy(data[offset:offset+64])
        print(f"Component {i+1}:")
        print(f"  ID:          {comp.component_id}")
        print(f"  Flags:       {comp.flags}")
        print(f"  Data Offset: {comp.data_offset} (0x{comp.data_offset:08X})")
        print(f"  Data Size:   {comp.data_size} bytes")
        print(f"  Chunk Size:  {comp.chunk_size} bytes")
        print(f"  Version:     {comp.major}.{comp.minor}.{comp.build}.{comp.rev}")
        print("-" * 60)

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python parse_manifest.py <path_to_firmware.bin>")
        sys.exit(1)
    parse_manifest(sys.argv[1])
