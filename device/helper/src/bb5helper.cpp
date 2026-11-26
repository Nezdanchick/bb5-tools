/*
 * bb5helper.cpp — Unified on-device helper bridge (Stage 1, no TCB) for bb5-tools
 *
 * Commands:
 *   <uid_hex> | launch <uid_hex>     Resolve & launch target app UID
 *   uninstall [--dry-run] <uid_hex>  Delegate to TCB+AllFiles stage 2
 *   job <job_file_path>              Delegate SISX/list uninstall job to stage 2
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

#include "symbian_defs.h"

_LIT16(KStage2C,     "C:\\sys\\bin\\bb5helper_tcb.exe");
_LIT16(KStage2Bare,  "bb5helper_tcb.exe");
_LIT16(KOutLogPath,  "C:\\data\\bb5h_log.txt");
_LIT16(KEmptyArgs,   "");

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

static bool MatchPrefix(const TText16* ptr, TInt len, const char* word) {
    TInt i = 0;
    while (word[i]) {
        if (i >= len || ptr[i] != (TText16)(TUint8)word[i]) return false;
        i++;
    }
    return (i == len || ptr[i] <= ' ');
}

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

static void DumpTcbOutput() {
    RFs fs;
    if (fs.Connect() != KErrNone) return;
    RFile f;
    TInt r = f.Open(fs, KOutLogPath, EFileRead | EFileShareAny);
    RDebug::Printf("[BB5HELPER] output log open err=%d\n", r);
    User::After(20000);
    if (r == KErrNone) {
        TUint8 buf[512];
        char line[360];
        int lpos = 0;
        for (;;) {
            TPtr8 ptr(buf, 0, sizeof(buf));
            if (f.Read(ptr) != KErrNone || ptr.Length() == 0) break;
            for (TInt i = 0; i < ptr.Length(); i++) {
                char c = (char)buf[i];
                if (c == '\r') continue;
                if (c == '\n') {
                    line[lpos] = '\0';
                    if (lpos > 0) {
                        RDebug::Printf("%s\n", line);
                        User::After(20000);
                    }
                    lpos = 0;
                } else if (lpos < (int)sizeof(line) - 1) {
                    line[lpos++] = c;
                }
            }
        }
        if (lpos > 0) {
            line[lpos] = '\0';
            RDebug::Printf("%s\n", line);
            User::After(20000);
        }
        f.Close();
        fs.Delete(KOutLogPath);
    }
    fs.Close();
}

static TInt RunStage2(const TDesC16& args) {
    RProcess proc;
    TInt err = proc.Create(KStage2C, args);
    if (err != KErrNone) {
        err = proc.Create(KStage2Bare, args);
    }
    if (err == KErrNone) {
        TRequestStatus st;
        proc.Logon(st);
        proc.Resume();
        User::WaitForRequest(st);
        RDebug::Printf("[BB5HELPER] stage2 finished status=%d exitType=%d exitReason=%d\n",
                       st.Int(), (TInt)proc.ExitType(), proc.ExitReason());
        User::After(20000);
        proc.Close();
        DumpTcbOutput();
    } else {
        RDebug::Printf("[BB5HELPER] Failed to spawn stage 2 (err=%d)\n", err);
    }
    return err;
}

static TInt LaunchByUid(const TText16* ptr, TInt len) {
    if (len >= 2 && ptr[0] == '0' && (ptr[1] == 'x' || ptr[1] == 'X')) {
        ptr += 2;
        len -= 2;
    }
    TUint32 targetUid = ParseHex(ptr, len);
    RDebug::Printf("[BB5HELPER] Target UID=0x%08X", targetUid);

    const TDesC16* targetExe = nullptr;
    const char* appName = "Unknown";
    for (TUint i = 0; i < sizeof(kKnownApps) / sizeof(kKnownApps[0]); i++) {
        if (kKnownApps[i].uid == targetUid) {
            targetExe = kKnownApps[i].path;
            appName = kKnownApps[i].name;
            break;
        }
    }
    if (!targetExe) {
        RDebug::Printf("[BB5HELPER] UID 0x%08X not found in known list", targetUid);
        return KErrNotFound;
    }

    RDebug::Printf("[BB5HELPER] Launching %s...", appName);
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
        RDebug::Printf("[BB5HELPER] Launched %s!", appName);
    } else {
        RDebug::Printf("[BB5HELPER] Launch failed: %d", err);
    }
    return err;
}

extern "C" TInt E32Main() {
    TBuf16<256> cmdLine;
    User::CommandLine(cmdLine);

    TInt len = cmdLine.Length();
    const TText16* ptr = cmdLine.Ptr();
    while (len > 0 && *ptr <= ' ') { ptr++; len--; }

    if (MatchPrefix(ptr, len, "uninstall") || MatchPrefix(ptr, len, "job")) {
        TPtrC16 args(ptr, len);
        return RunStage2(args);
    }

    if (MatchPrefix(ptr, len, "launch")) {
        ptr += 6; len -= 6;
        while (len > 0 && *ptr <= ' ') { ptr++; len--; }
    }
    return LaunchByUid(ptr, len);
}
