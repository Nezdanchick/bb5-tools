# bb5-tools

Host utilities and native CMake Symbian E32/SISX build toolchain for Nokia BB5 devices:
USB transport, AT commands, OBEX, App TRK/MetroTRK, file transfer, and
Symbian application debugging. Device models are detected or selected at runtime.
NAND access and firmware flashing are deliberately not included.
The Symbian toolchain (`elf2e32`, `sisxgen`, `Symbian.cmake`) can be used by
independent Symbian C/C++ projects.

The platform table includes known BB5 variants, but the current hardware
validation device is an E72. Entries for other families are not a claim that
every command has been validated on those devices.

## Build and use

Requires CMake (>= 3.20), a C compiler, `clang`, `ld.lld`, `llvm-ar` (or `ar`),
pthreads, `libusb-1.0`, `zlib`, `openssl` (`libcrypto`), `libpng`, and `libjpeg`.

```sh
make
sudo make install
./build/bb5-tools info
./build/bb5-tools ls
./build/bb5-tools mkdir E:/files
./build/bb5-tools upload /path/to/file E:/files/file.bin
./build/bb5-tools download E:/files/file.bin ./file.bin
./build/bb5-tools rm E:/files/file.bin
./build/bb5-tools install /path/to/package.sisx --drive C
./build/bb5-tools uninstall /path/to/package.sisx --drive C
./build/bb5-tools reinstall /path/to/package.sisx --drive C
./build/bb5-tools debug 0x10005903
./build/bb5-tools --help
man bb5
```

For local packages, `install` and `reinstall` upload to `E:\testtemp.sis`
by default or with `--drive E`. With `--drive C` they use `C:\data\testtemp.sis`.
If the upload fails, the command stops without trying another drive.

After upload, `install` and `reinstall` wait up to 180 seconds for SWInstall
and report elapsed time every 15 seconds. A timeout leaves the installation
status unknown. The phone may still be unpacking the package.

The `ls`, `mkdir`, `rm`, `upload`, and `download` commands use OBEX and may
interrupt an active App TRK connection.

Build as your normal user; `sudo make install` only installs existing build
outputs and does not rebuild them as root.

Install the `bb5` command (built locally as `bb5-tools`), `elf2e32`, `sisxgen`,
the CMake Symbian toolchain, runtime files, and documentation under `/usr/local`
with `sudo make install`. `PREFIX` changes the install prefix; `DESTDIR` stages
files for packaging without writing to the live filesystem:

```sh
make install PREFIX="$HOME/.local"
make install DESTDIR="$PWD/package-root" PREFIX=/usr
```

### Symbian CMake Toolchain (`elf2e32` & `sisxgen`)

After `sudo make install`, any C/C++ CMake project can target Symbian OS v9.x
(9.1–9.4) and produce signed `.sisx` packages directly from standard
`add_executable(...)` targets without Python scripts or a legacy Symbian SDK:

```sh
cmake -B build \
  -DCMAKE_TOOLCHAIN_FILE=/usr/local/share/bb5-tools/cmake/Symbian.cmake \
  -DSYMBIAN_OS_VERSION=9.3
cmake --build build
```

See [`docs/e32.md`](docs/e32.md) for full CMake target properties, `symbian_package()`
usage, and `elf2e32` / `sisxgen` CLI documentation. It creates a persistent
self-signed RSA-1024 development certificate under `~/.local/share/bb5-tools/cert/`
(overridable via `SYMBIAN_CERT_DIR` / `--cert-dir`) so `make clean` does not break
reinstalling packages on the phone.

File paths are supplied explicitly; `bb5-tools` does not search sibling
projects for packages or other files.

`debug <app-UID>`, `uninstall <package.sisx|UID>`, and `reinstall <package.sisx>` share a
single unified on-device helper package (`bb5helper.sisx`: `C:\sys\bin\bb5helper.exe` +
TCB/AllFiles stage-2 `C:\sys\bin\bb5helper_tcb.exe`). Common built-in applications
(Clock, Phone, Contacts, Calendar, Browser, etc.) are resolved immediately via host-side
lookup to ROM (`Z:\sys\bin\...`). For custom UIDs or privileged uninstalls, if `bb5helper.exe`
is missing, `bb5-tools` automatically uploads and silently installs `bb5helper.sisx` to `C:`
over TRK before running the requested operation.

The helper is built autonomously with Clang, `ld.lld`, `elf2e32`, and `sisxgen`
via the CMake Symbian toolchain without needing a legacy Symbian SDK or `EPOCROOT`:

```sh
make helper
```

The executable path defaults to `C:\sys\bin\bb5helper.exe` and can be changed with
`BB5_TRK_HELPER`. The SISX defaults to `device/helper/build/bb5helper.sisx`; set
`BB5_TRK_HELPER_SIS` to use another package. `make install` stages `bb5helper.sisx`
under `/usr/local/share/bb5-tools/` for automatic deployment.

## App TRK

The USB OST framing and stop-and-wait startup sequence follow the Nokia MetroTRK
protocol (compatible with Qt Creator's Symbian target monitor). See
[`docs/trk.md`](docs/trk.md) for discovery, framing, startup sequence, launch
and validated hardware behavior.

## Hardware coverage

Supported chipset families represented in the device database are RAP3G,
RAP3GS, RAPIDO, RAPUYAMA and PEARL. USB interfaces, partition layouts, modem
commands and memory maps can vary between devices and firmware revisions; the
database is an input to runtime selection, not proof of universal behavior.
