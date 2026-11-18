# bb5-tools

Host utilities and generic Symbian E32/SISX build tools for Nokia BB5 devices:
USB transport, AT commands, OBEX, App TRK/MetroTRK, crash-log access and
guarded flash operations. Device models are detected or selected at runtime.
The E32/SISX backend is also consumed by `bb5-loader` to keep the image
converter and package writer in one place.

The platform table includes known BB5 variants, but the current hardware
validation device is an E72. Entries for other families are not a claim that
every command has been validated on those devices.

## Build and use

Requires a C compiler, pthreads and libusb 1.0 development files.

```sh
make
./build/bb5-tools info
./build/bb5-tools obex --push /path/to/zImage E:/linux/zImage
./build/bb5-tools install /path/to/package.sisx
./build/bb5-tools logs 0x10005903
```

Install the executable and project documentation under `/usr/local` with
`make install` (use `sudo` if required). `PREFIX` changes the install prefix;
`DESTDIR` stages files for packaging without writing to the live filesystem:

```sh
make install PREFIX="$HOME/.local"
make install DESTDIR="$PWD/package-root" PREFIX=/usr
```

The shared E32 converter and SISX packager accept project-supplied input and
manifest files:

```sh
make e32 E32_INPUT=build/app.elf E32_OUTPUT=build/app.exe E32_UID3=0xE0000BB5
make sisx SISX_MANIFEST=package.json SISX_ROOT=. SISX_OUTPUT=build/app.sisx
```

SISX generation also needs Python `Pillow`, `numpy`, `cryptography` and OpenSSL.
It creates a local self-signed development certificate under the project's
`build/cert/`; a phone may require that certificate to be trusted before it
accepts the package.

File paths are supplied explicitly; `bb5-tools` does not search sibling
projects for kernels, packages or device-tree files. `deploy-linux` accepts
the same explicit payload paths.

`logs <app-UID>` starts any registered application through Symbian AppArc.
Common built-in applications (Clock, Phone, Contacts, Calendar, Browser, etc.)
are resolved immediately via host-side lookup to their ROM binaries
(`Z:\sys\bin\...`). For third-party or custom packages, `bb5-tools` checks for
its generic on-device bridge (`C:\sys\bin\bb5uidlaunch.exe`). If missing, it
automatically uploads and silently installs `bb5uidlaunch.sisx` over TRK before
launching the target process.

The bridge is built autonomously with modern LLVM/Clang and Python tools
without needing a legacy Symbian SDK or EPOCROOT:

```sh
make uid-launcher
```

The executable path defaults to `C:\sys\bin\bb5uidlaunch.exe` and can be
changed with `BB5_TRK_UID_LAUNCHER`. The SISX defaults to
`device/uid-launcher/build/bb5uidlaunch.sisx`; set
`BB5_TRK_UID_LAUNCHER_SIS` to use another package. `make install` stages
`bb5uidlaunch.sisx` under `/usr/local/share/bb5-tools/` for automatic deployment.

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
