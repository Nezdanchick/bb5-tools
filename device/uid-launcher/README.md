# UID launcher bridge

MetroTRK's `CreateProcess` accepts an executable path. It has no operation
that turns an application UID into an executable. This small Symbian EKA2
program delegates UID lookup to the phone's AppArc service through
`RApaLsSession::StartDocument`.

Build the E32 executable with a compatible Symbian SDK and package it with
the shared `bb5-tools` SISX backend:

```sh
make -C bb5-tools uid-launcher EPOCROOT=/path/to/symbian/sdk/
```

The generated `build/bb5uidlaunch.sisx` is signed with a local development
certificate. Its first `logs <app-UID>` call checks for the installed bridge
and installs this SISX through TRK if needed. The package installs the bridge
at `C:\sys\bin\bb5uidlaunch.exe`. The bridge requires `SwEvent` to start
another application. To override the executable or package location, set
`BB5_TRK_UID_LAUNCHER` or `BB5_TRK_UID_LAUNCHER_SIS` in the host environment.

This project does not contain per-application UIDs or executable paths.
