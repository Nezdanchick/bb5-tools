# App TRK / MetroTRK

`bb5-tools` communicates with the Symbian debug monitor over its USB serial
interface. The packet framing and startup ordering are based on Nokia MetroTRK
protocol standards. No proprietary SDK binaries participate in this build.

> [!CAUTION]
> **Do NOT run `bb5-tools obex` (or any USB OBEX commands) while App TRK / MetroTRK is running.**
> OBEX resets the Nokia USB composite interface and drops the active TRK debug session.
> Use TRK file-transfer commands (`bb5-tools push`, `bb5-tools pull`, `bb5-tools cat`) instead.

## Commands

Run from this project directory:

```sh
./build/bb5-tools debug                                        # verify TRK connection and listen for logs
./build/bb5-tools logs                                         # alias for debug
./build/bb5-tools logs 0x10005903                              # resolve and launch installed app by UID
./build/bb5-tools logs E:\\sys\\bin\\app.exe                   # launch an explicit executable, then listen
./build/bb5-tools logs --port /dev/ttyACM1                     # select a serial node
./build/bb5-tools install app.sisx [--drive C|E]               # silent install via TRK
./build/bb5-tools uninstall app.sisx [--drive C|E] [--dry-run] # uninstall package using its SISX manifest + registry
./build/bb5-tools uninstall 0xE72F2C8F [--dry-run]             # uninstall by scanning sisregistry\<uid>\*.reg
./build/bb5-tools reinstall app.sisx [--drive C|E]             # clean uninstall + install via TRK
```

To quickly verify that App TRK is connected and responding over USB, run `bb5-tools debug` (or `timeout 4 bb5-tools debug`); seeing `Handshake established!` confirms the link is live.

MetroTRK `CreateProcess` accepts an executable path, not an application UID, and runs without `TCB`/`AllFiles`.
For UID mode, `bb5-tools` first checks for known built-in apps (Clock, Phone,
Contacts, Calendar, Browser, etc.) and maps them directly to ROM paths
(`Z:\sys\bin\...`).

For third-party UID launches and full package uninstallation, `bb5-tools` uses a single unified on-device helper package `bb5helper.sisx` (`C:\sys\bin\bb5helper.exe` + TCB/AllFiles stage 2 `C:\sys\bin\bb5helper_tcb.exe`). If missing, `bb5-tools` automatically locates `bb5helper.sisx` (built locally or installed at `/usr/local/share/bb5-tools/bb5helper.sisx`), transfers and silently installs it onto `C:` via TRK (`0x4D`), then executes it:
- **UID launch**: executes `RProcess::Create` + `proc.Resume()`.
- **Uninstall by `.sisx` (`uninstall app.sisx`)**: parses the local `.sisx` controller TLV (`SISInfo`/`SISInstallBlock`), uploads a job list to `C:\data\bb5h_in.txt`, kills running processes matching that `SecureId`, deletes every listed payload/resource (plus `C:\sys\hash\*` for `E:`/`F:` binaries), and removes `sisregistry\<uid>\` and `private\<uid>\`.
- **Uninstall by UID (`uninstall 0x...`)**: kills matching `SecureId` processes, scans `sisregistry\<uid>\*.reg` on device, and removes registered payloads, `sisregistry\<uid>\`, `private\<uid>\`, and `sys\hash\`.

Build the unified helper package autonomously with:

```sh
make helper
```

The helper is built using LLVM Clang, `ld.lld`, shared EKA2 CRT0 stubs, and
native `elf2e32`/`sisxgen` CMake targets with no Python or external SDK dependencies.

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
