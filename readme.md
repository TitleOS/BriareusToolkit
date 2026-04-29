# BriareusToolkit

A collection of Python utilities for interfacing with Xbox GIP (GameInput Protocol) controllers on Windows. These tools were developed through static analysis of the Xbox accessory firmware update toolchain using Ghidra, and implement the same IOCTL-level logic used internally by Microsoft's tooling.

> **Platform:** Windows only  
> **Python:** 3.8+ (64-bit supported)
> **Hardware Required:** You **must** use the official **Xbox Wireless Adapter for Windows** (the USB dongle) or a PC with built-in Xbox Wireless. These scripts rely on proprietary "Accessory Radio" commands (`IOCTL 0x40001C20`) that are only exposed by the `xinputhid.sys` driver. Standard USB cable and Bluetooth connections use different drivers that do not support these IOCTLs.
> **Privileges:** You **must** run these scripts as `NT AUTHORITY\SYSTEM`. The driver interface (`\\.\XboxGIP_Admin`) is secured with a Security Descriptor that requires the `xboxAccessoryManagement` UWP capability SID. Standard Administrator prompts will fail with `[WinError 5] Access is denied`. Use a tool like [PsExec](https://learn.microsoft.com/en-us/sysinternals/downloads/psexec) (`psexec -s -i cmd.exe`) to run the scripts. You may also need to stop the background Xbox Accessory Management Service (`net stop XboxGipSvc`) to free the handle.

⚠️ **WARNING - DISCLAIMER OF LIABILITY** ⚠️
> **DO NOT USE THESE SCRIPTS TO FLASH PRODUCTION HARDWARE UNLESS YOU KNOW EXACTLY WHAT YOU ARE DOING.** Writing incorrect firmware or interrupting the update state machine will permanently brick your controller. The authors are not responsible for damaged hardware, voided warranties, or any other loss resulting from the use of this toolkit. Use at your own risk.

---

## Scripts

### `parse_manifest.py`

Parses and prints the global header and component chunk structures from a proprietary Xbox firmware `.bin` file.

**What it does:**
- Validates the `rdhm` file magic.
- Prints the global firmware version, file size, and component count.
- Enumerates each firmware component (chunk), printing its ID, offset within the `.bin` file, raw size, and version metadata.

**Usage:**
```
python parse_manifest.py path_to_firmware.bin
```

---

### `update_firmware.py`

A structural Python implementation of the `FUN_140001b2c` firmware update state machine.

**What it does:**
- Parses a given firmware `.bin` manifest file.
- Issues `IOCTL 0x40001C34` commands to `\\.\XboxGIP_Admin`.
- Steps through the state machine: sending `PrepareForUpdate`, chunking component data into 56-byte `WRITE_BLOCK` payloads, and finalizing the flash with `CompleteUpdate` and `Reset`.

> **Note:** This is an experimental structural wrapper based on static analysis. To execute a safe flash, you must capture a USB trace of an official update to verify exact byte alignments within the `UpdateCommandBuffer.data` field before running this against live hardware.

**Usage:**
```
python update_firmware.py \\.\XboxGIP_Admin path_to_firmware.bin
```

---

### `get_controller_stats.py`

Reads internal wireless radio statistics (Phoenix and Dragon stats) for paired controllers.

**What it does:**
- Queries the Xbox Wireless Adapter for the connected device list (`IOCTL 0x40001CA4`).
- For each paired controller, issues `IOCTL 0x40001CC8` (`GetDeviceStats`) using the device's 64-bit ID.
- Parses the massive 48KB response buffer into "Phoenix Stats" and "Dragon Stats", tracking metrics like total packets sent/received, latencies, drop counts, RSSI, and noise variance.

**Usage:**
```
python get_controller_stats.py
```

---

### `list_gip_devices.py`

List GIP (GameInput Protocol) devices by their Win32 device paths.

**What it does:**
- Uses PowerShell to enumerate HID devices via `Get-PnpDevice`
- Filters devices based on the class `HIDClass` and matches the `FriendlyName` with 'Xbox', 'Gamepad', or 'Controller'
- Extracts the `InstanceId` and converts it to a Win32 device path (e.g., `\\?\...`)

**Usage:**
```
python list_gip_devices.py [--all]
```

---

### `get_radio_fw.py`

Reads the accessory radio firmware and driver version from a single GIP device using its path.

**What it does:**
- Opens a device handle to the specified GIP device path
- Issues `IOCTL 0x40001C20` (`GetAccRadioFWAndDriverVersion`) to the device
- Parses the 28-byte response buffer to display the firmware and driver version numbers (major.minor.build.revision)

**Usage:**
```
python get_radio_fw.py
```

---

### `check_controller_firmware.py`

Enumerates connected GIP controllers and checks whether each one's firmware meets the minimum version thresholds hardcoded in the original toolchain.

**What it does:**
- Opens `\\.\XboxGIP_Admin` and issues `IOCTL 0x40001C20` to read firmware and driver version numbers
- Classifies each controller by family and variant (Green vs. Xiphos) using USB PID matching, with a version-range heuristic fallback
- Applies per-variant minimum firmware version checks, including compound patch-level boundary conditions for Crete and Spider hardware
- Prints each controller's variant, firmware version, driver version, and up-to-date status
- Warns if any Xiphos controller is out of date

**Supported controller variants:**

| Family | Green (odd type) | Xiphos (even type) | Min FW (Xiphos) |
|--------|-----------------|-------------------|-----------------|
| Langley | Type 1 | Type 2 | minor >= 0x957 |
| Troy | Type 3 | Type 4 | minor >= 0x957 |
| Crete | Type 5 | Type 6 | minor > 0x751, or == 0x750 with build > 0 |
| Spider | Type 7 | Type 8 | minor > 0x5E2, or == 0x5E2 with build > 0xB |
| Zephyrus | Type 9 | Type 10 | minor >= 0x690 |
| Delphi | Type 11 | Type 12 | minor >= 0x690 |

Green controllers are never flagged as outdated — this matches the original binary's behavior exactly.

**Usage:**
```
python check_controller_firmware.py
```

**Example output:**
```
────────────────────────────────────────────────────────────────
  Xbox GIP Controller Firmware Status
────────────────────────────────────────────────────────────────

  Controller 1: Spider (Xiphos)
    Type code :  8
    FW version: 6.1506.0.0
    DRV version: 1.0.0.0
    Status    : Up to date

  Controller 2: Crete (Green)
    Type code :  5
    FW version: 5.17.0.0
    DRV version: 1.0.0.0
    Status    : N/A (Green)

────────────────────────────────────────────────────────────────

  All Xiphos controllers are up to date.
```

---

### `gip_wireless.py`

Reads wireless state, enumerates connected wireless devices, and sets the wireless channel mode on GIP controllers.

**What it does:**
- Issues `IOCTL 0x40001CBC` (`GetWirelessState`) to read the current wireless channel, radio state, and associated flags
- Issues `IOCTL 0x40001CA4` (`GetWirelessDeviceList`) to enumerate paired wireless devices and their connection status
- Sets the wireless channel mode (wired, wireless, or auto) via `IOCTL 0x40001CC0`

> **Note on `set-channel`:** The set-channel IOCTL code (`0x40001CC0`) is derived from the vtable dispatch target in `FUN_14002A678` and has not been confirmed against a live capture. If the command returns a failure HRESULT, the backing IOCTL code may need adjustment after further analysis of the Xiphos interface object's vtable.

**Usage:**
```
python gip_wireless.py state
python gip_wireless.py devices
python gip_wireless.py set-channel wireless
python gip_wireless.py set-channel wired
python gip_wireless.py set-channel auto
python gip_wireless.py set-channel 1
```

**Channel values:**

| Value | Alias | Meaning |
|-------|-------|---------|
| `0` | `wired` | Switch to wired mode |
| `1` | `wireless` | Switch to wireless mode |
| `255` | `auto` | Force swap regardless of current state |

**Example output (`state`):**
```
Wireless State  \\.\XboxGIP_Admin
  Channel              :   1  (Wireless ch.1)
  Flags                : 0x03
  Radio state          : 0x03  (Connected)
  State qword          : 0x0000000000000000
  Ushort field         : 0x0000
  Byte field           : 0x00
```

**Example output (`devices`):**
```
Wireless Device List  \\.\XboxGIP_Admin
  Device count: 2
  [ 0] Device ID: 0x0A1B2C3D4E  Connected
  [ 1] Device ID: 0x0F9E8D7C6B  Not connected
```

---

## Device Access

Both scripts open `\\.\XboxGIP_Admin` directly — the same named device used by Microsoft's own tooling (`FUN_140026F40`). No GUID enumeration or SetupAPI is involved. The Xbox GIP driver (`xinputhid` / `xgip.sys`) must be installed and the device must be present.

If you see `[WinError 2] The system cannot find the file specified` on open, the GIP driver isn't loaded or no controller is connected. If you see `[WinError 5] Access is denied`, try running as Administrator.

---

## Technical Background

These tools were reverse engineered from a Microsoft Xbox controller firmware update binary using Ghidra. Key functions analyzed:

| Address | Name (recovered) | Purpose |
|---------|-----------------|---------|
| `FUN_140026F40` | `OpenGIPHandle` | Opens `\\.\XboxGIP_Admin` |
| `FUN_1400289E4` | `GetControllerTypeCode` | COM property-store type classifier (returns 1–12) |
| `FUN_140026B98` | `GetAccRadioFWAndDriverVersion` | IOCTL 0x40001C20, reads FW + driver versions |
| `FUN_140026E34` | `GetWirelessState` | IOCTL 0x40001CBC, reads wireless channel + radio state |
| `FUN_140026D90` | `GetWirelessDeviceList` | IOCTL 0x40001CA4, enumerates paired devices |
| `FUN_1400299C8` | `IsFirmwareCurrent` | Per-variant minimum version check |
| `FUN_140005BFC` | `CheckAllControllerFirmware` | Outer loop, drives firmware outdated check |
| `FUN_140013220` | `WirelessStressThread` | Main wireless monitor/channel-change loop |
| `FUN_14002A678` | `SwapInterface` | Vtable dispatch for wireless channel set |
| `FUN_140028794` | `GetXiphosInterface` | Resolves Xiphos COM interface object |

---

## License

Mozilla Public License modified with CC. See license.md.