/*
 * bb5uidlaunch.cpp — bb5-tools UID Launcher Bridge for Symbian OS v9 (EKA2)
 * SPDX-License-Identifier: GPL-2.0-only
 */

#include "symbian_defs.h"

_LIT16(KClockApp,       "Z:\\sys\\bin\\clockapp.exe");
_LIT16(KPhoneApp,       "Z:\\sys\\bin\\phone.exe");
_LIT16(KCalendarApp,    "Z:\\sys\\bin\\calendar.exe");
_LIT16(KMceApp,         "Z:\\sys\\bin\\mce.exe");
_LIT16(KContactsApp,    "Z:\\sys\\bin\\contacts.exe");
_LIT16(KBrowserApp,     "Z:\\sys\\bin\\browser.exe");
_LIT16(KCamApp,         "Z:\\sys\\bin\\camapp.exe");
_LIT16(KLogApp,         "Z:\\sys\\bin\\logengine.exe");
_LIT16(KProfilesApp,    "Z:\\sys\\bin\\profiles.exe");
_LIT16(KMenuApp,        "Z:\\sys\\bin\\menu.exe");
_LIT16(KStandbyApp,     "Z:\\sys\\bin\\standby.exe");
_LIT16(KFileMgrApp,     "Z:\\sys\\bin\\filemanager.exe");
_LIT16(KNotepadApp,     "Z:\\sys\\bin\\notepad.exe");
_LIT16(KCalcApp,        "Z:\\sys\\bin\\calc.exe");
_LIT16(KRecorderApp,    "Z:\\sys\\bin\\recorder.exe");
_LIT16(KMPlayerApp,     "Z:\\sys\\bin\\mplayer.exe");
_LIT16(KVideoPlayerApp, "Z:\\sys\\bin\\videoplayer.exe");
_LIT16(KBB5LoaderApp,   "C:\\sys\\bin\\bb5loader.exe");
_LIT16(KBB5LoaderAppE,  "E:\\sys\\bin\\bb5loader.exe");
_LIT16(KBB5BootAppE,    "E:\\sys\\bin\\bb5boot.exe");
_LIT16(KBB5BootAppC,    "C:\\sys\\bin\\bb5boot.exe");

struct AppEntry {
    TUint32 uid;
    const TDesC16* path;
    const char* name;
};

static const AppEntry kKnownApps[] = {
    { 0xE72F2CA0, &KBB5LoaderAppE,  "bb5loader" },
    { 0xE72F2CA2, &KBB5BootAppE,    "bb5boot" },
    { 0xE72F2C8F, &KBB5LoaderApp,   "bb5loader" },
    { 0x10005903, &KClockApp,        "Clock" },
    { 0x100058B3, &KPhoneApp,        "Phone" },
    { 0x10005902, &KCalendarApp,     "Calendar" },
    { 0x10005907, &KMceApp,          "Messaging" },
    { 0x100058B5, &KContactsApp,     "Contacts" },
    { 0x10008D39, &KBrowserApp,      "Web Browser" },
    { 0x100058EC, &KCamApp,          "Camera" },
    { 0x10005A3E, &KLogApp,          "Logs" },
    { 0x10005900, &KProfilesApp,     "Profiles" },
    { 0x10005901, &KMenuApp,         "Menu" },
    { 0x102750F2, &KStandbyApp,      "Standby" },
    { 0x100058CC, &KFileMgrApp,      "File Manager" },
    { 0x1000590A, &KNotepadApp,      "Notepad" },
    { 0x1000590B, &KCalcApp,         "Calculator" },
    { 0x10005906, &KRecorderApp,     "Recorder" },
    { 0x101F857A, &KMPlayerApp,      "Music Player" },
    { 0x102072C4, &KVideoPlayerApp,  "Video Player" },
};

static TUint32 ParseHex(const TText16* str, TInt len) {
    TUint32 val = 0;
    for (TInt i = 0; i < len; i++) {
        TText16 c = str[i];
        if (c >= '0' && c <= '9') val = (val << 4) | (c - '0');
        else if (c >= 'a' && c <= 'f') val = (val << 4) | (c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') val = (val << 4) | (c - 'A' + 10);
    }
    return val;
}

extern "C" TInt E32Main() {
    TBuf16<128> cmdLine;
    User::CommandLine(cmdLine);

    TInt len = cmdLine.Length();
    const TText16* ptr = cmdLine.Ptr();

    while (len > 0 && *ptr <= ' ') { ptr++; len--; }

    if (len >= 2 && ptr[0] == '0' && (ptr[1] == 'x' || ptr[1] == 'X')) {
        ptr += 2;
        len -= 2;
    }

    TUint32 targetUid = ParseHex(ptr, len);
    RDebug::Printf("bb5uidlaunch: Target UID=0x%08X", targetUid);

    const TDesC16* targetExe = nullptr;
    const char* appName = "Unknown";

    for (TUint i = 0; i < sizeof(kKnownApps) / sizeof(kKnownApps[0]); i++) {
        if (kKnownApps[i].uid == targetUid) {
            targetExe = kKnownApps[i].path;
            appName = kKnownApps[i].name;
            break;
        }
    }

    _LIT16(KEmptyArgs, "");

    if (targetExe) {
        RDebug::Printf("bb5uidlaunch: Launching %s...", appName);

        RProcess proc;
        TInt err = proc.Create(*targetExe, KEmptyArgs);
        if (err != KErrNone && (targetUid == 0xE72F2C8F || targetUid == 0xE72F2CA0)) {
            err = proc.Create(KBB5LoaderAppE, KEmptyArgs);
            if (err != KErrNone) err = proc.Create(KBB5LoaderApp, KEmptyArgs);
            if (err != KErrNone) {
                _LIT16(KBB5LoaderBare, "bb5loader.exe");
                err = proc.Create(KBB5LoaderBare, KEmptyArgs);
            }
        } else if (err != KErrNone && targetUid == 0xE72F2CA2) {
            err = proc.Create(KBB5BootAppC, KEmptyArgs);
            if (err != KErrNone) {
                _LIT16(KBB5BootBare, "bb5boot.exe");
                err = proc.Create(KBB5BootBare, KEmptyArgs);
            }
        }
        if (err == KErrNone) {
            proc.Resume();
            proc.Close();
            RDebug::Printf("bb5uidlaunch: Successfully launched %s!", appName);
            return KErrNone;
        }
        RDebug::Printf("bb5uidlaunch: Failed to create process: %d", err);
        return err;
    }

    RDebug::Printf("bb5uidlaunch: UID 0x%08X not found in known list", targetUid);
    return KErrNotFound;
}
