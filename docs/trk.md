# App TRK / MetroTRK

`bb5-tools` communicates with the Symbian debug monitor over its USB serial
interface. The packet framing and startup ordering are based on Nokia MetroTRK
protocol standards. No proprietary SDK binaries participate in this build.

## Commands

Run from this project directory:

```sh
./build/bb5-tools logs                         # connect and listen
./build/bb5-tools logs 0x10005903              # resolve and launch installed app by UID
./build/bb5-tools logs E:\\sys\\bin\\app.exe  # launch an explicit executable, then listen
./build/bb5-tools logs --port /dev/ttyACM1      # select a serial node
```

MetroTRK `CreateProcess` accepts an executable path, not an application UID.
For UID mode, `bb5-tools` first checks for known built-in apps (Clock, Phone,
Contacts, Calendar, Browser, etc.) and maps them directly to ROM paths
(`Z:\sys\bin\...`).

For custom or third-party apps, `bb5-tools` checks for its generic bridge at
`C:\sys\bin\bb5uidlaunch.exe`. If missing, `bb5-tools` automatically locates
`bb5uidlaunch.sisx` (built locally or installed at
`/usr/local/share/bb5-tools/bb5uidlaunch.sisx`), transfers and silently installs
it via the TRK installer command (`0x4D`), then launches it with the target UID.
The bridge executes `RProcess::Create` + `proc.Resume()` on the device.

Build the bridge package autonomously with:

```sh
make uid-launcher
```

The bridge is built using LLVM Clang, `ld.lld`, custom EKA2 CRT0 stubs, and
internal `e32.py`/`sisx.py` packers with no external SDK dependencies.

## Port discovery and opening

Automatic discovery considers Nokia USB serial nodes (USB vendor ID `0421`)
under `/dev/serial/by-id`, `/dev/ttyACM*`, and `/dev/ttyUSB*`. In dual-ACM
configurations (e.g. Nokia E72), `/dev/ttyACM0` is the AT modem/DUN channel and
`/dev/ttyACM1` is the App TRK / PC Suite communication endpoint. `bb5-tools`
identifies and prefers the TRK serial port.

The serial port is opened read/write without becoming the controlling
terminal. The setup configures raw I/O (B115200, 8N1, `CS8`, `CREAD`, `CLOCAL`),
disables software flow control, and asserts DTR/RTS for the Nokia ECACM USB
transport.

## Framing and startup

USB communication uses Nokia OST framing encapsulating HDLC frames:
- **OST header**: 4 bytes: `01 90` prefix followed by 16-bit big-endian length of the HDLC frame.
- **HDLC frame**: starts and ends with flag byte `7E`. Within the frame, bytes `7E` and `7D` are escaped with `7D` followed by byte XOR `0x20`.
- **FCS**: 1-byte checksum at the end of the frame (one's complement of the payload sum modulo 256).
- OST debug text frames (`01 02`) are decoded and displayed in real time.

The startup queue follows the proven MetroTRK token handshake:

1. Ping (`00`, token 0).
2. Disconnect (`02`, token 1).
3. Supported command mask (`05`, token 2).
4. CPU type (`06`, token 3).
5. Versions (`04`, token 4).
6. Connect (`01`, token 5).

Each command waits for a correlated MetroTRK ACK (`0x80`, matching token, status `0x00`).

## Launch and logs

Launch sends MetroTRK `CreateProcess` (`0x40`) with the Symbian executable path,
parses PID/TID from the reply, then sends `Continue` (`0x18`). The listener
captures `RDebug::Printf` records, OST text messages, thread life-cycle events,
and panics in real time. Press Ctrl+C to disconnect cleanly.

## Validation status

Validated on hardware (Nokia E72-1, Symbian 9.3 S60 3rd Edition FP2, RAPUYAMA ARM1176):
- OST framing (`01 90`) and HDLC packaging fully functional on `/dev/ttyACM1`.
- Full token handshake sequence verified with real-time ACKs.
- Device reports CPU type 4.0 (ARM), Little-Endian, TRK protocol version 3.1.
- Target application launch and log streaming operational.
