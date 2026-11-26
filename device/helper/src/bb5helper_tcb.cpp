/*
 * bb5helper_tcb.cpp — Stage 2 (TCB | AllFiles) privileged operations for bb5-tools Helper
 *
 * Modes:
 *   job <in_path>                    Execute DRY/UID/DEL job generated from .sisx on host
 *   uninstall [--dry-run] <uid_hex>  Remove package by scanning sisregistry\<uid>\*.reg
 *
 * Note: elf2e32 puts .bss in read-only code segment (iDataSize=0), so ALL
 * mutable state must live on the stack (inside UninstCtx), never globals/statics.
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

#include "symbian_defs.h"

_LIT16(KOutLogPath, "C:\\data\\bb5h_log.txt");

static bool IsHex(TText16 c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

static TUint32 HexVal(TText16 c) {
    if (c >= '0' && c <= '9') return (TUint32)(c - '0');
    if (c >= 'a' && c <= 'f') return (TUint32)(c - 'a' + 10);
    return (TUint32)(c - 'A' + 10);
}

static void FormatHexLower(TUint32 val, char out[9]) {
    const char* hex = "0123456789abcdef";
    for (int i = 7; i >= 0; i--) {
        out[i] = hex[val & 0xF];
        val >>= 4;
    }
    out[8] = '\0';
}

static char ToLowerAscii(char c) {
    return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
}

static bool EndsWithCI(const TText16* s, TInt len, const char* suffix) {
    int slen = 0;
    while (suffix[slen]) slen++;
    if (len < slen) return false;
    for (int i = 0; i < slen; i++) {
        char a = ToLowerAscii((char)(s[len - slen + i] & 0xFF));
        char b = ToLowerAscii(suffix[i]);
        if (a != b) return false;
    }
    return true;
}

static bool StartsWithCI(const char* s, const char* prefix) {
    while (*prefix) {
        if (ToLowerAscii(*s++) != ToLowerAscii(*prefix++)) return false;
    }
    return true;
}

static void BuildPath16(TBuf16<256>& dst, const char* utf8) {
    TInt i = 0;
    while (utf8[i] && i < 255) {
        dst.iBuf[i] = (TText16)(TUint8)utf8[i];
        i++;
    }
    dst.iBuf[i] = 0;
    dst.SetLength(i);
}

static void AppendPath16(TBuf16<256>& dst, const TText16* dir, TInt dirLen,
                         const TText16* name, TInt nameLen) {
    TInt pos = 0;
    for (TInt i = 0; i < dirLen && pos < 254; i++) dst.iBuf[pos++] = dir[i];
    if (pos > 0 && dst.iBuf[pos - 1] != '\\' && pos < 254) dst.iBuf[pos++] = '\\';
    for (TInt i = 0; i < nameLen && pos < 255; i++) dst.iBuf[pos++] = name[i];
    dst.iBuf[pos] = 0;
    dst.SetLength(pos);
}

static int FmtStr(char* dst, int pos, int max, const char* s) {
    while (*s && pos < max - 1) dst[pos++] = *s++;
    dst[pos] = '\0';
    return pos;
}

static int FmtInt(char* dst, int pos, int max, TInt v) {
    if (v < 0 && pos < max - 1) {
        dst[pos++] = '-';
        v = -v;
    }
    char tmp[16];
    int n = 0;
    if (v == 0) tmp[n++] = '0';
    else {
        TUint32 uv = (TUint32)v;
        while (uv > 0 && n < 15) {
            tmp[n++] = (char)('0' + (uv % 10));
            uv /= 10;
        }
    }
    while (n > 0 && pos < max - 1) dst[pos++] = tmp[--n];
    dst[pos] = '\0';
    return pos;
}

struct UninstCtx {
    TInt deleted;
    TInt failed;
    bool dryRun;
    RFile logFile;
    bool hasLog;
    TUint32 seen[64];
    TInt seenCount;
};

static void LogWriteLine(UninstCtx& ctx, const char* line, TInt len) {
    RDebug::Printf("%s\n", line);
    if (ctx.hasLog) {
        TPtrC8 d1(line, len);
        ctx.logFile.Write(d1);
        TPtrC8 d2("\n", 1);
        ctx.logFile.Write(d2);
        ctx.logFile.Flush();
    }
}

static void PrintPath16(UninstCtx& ctx, const char* tag, const TDesC16& p, TInt err, bool hasErr) {
    char line[340];
    int pos = 0;
    pos = FmtStr(line, pos, sizeof(line), "[BB5HELPER] ");
    pos = FmtStr(line, pos, sizeof(line), tag);
    pos = FmtStr(line, pos, sizeof(line), " ");
    TInt len = p.Length();
    if (len > 255) len = 255;
    const TText16* ptr = p.Ptr();
    for (TInt i = 0; i < len && pos < (int)sizeof(line) - 24; i++) {
        TText16 c = ptr[i];
        line[pos++] = (c >= 0x20 && c < 0x7F) ? (char)c : '?';
    }
    if (hasErr) {
        pos = FmtStr(line, pos, sizeof(line), " (err=");
        pos = FmtInt(line, pos, sizeof(line), err);
        pos = FmtStr(line, pos, sizeof(line), ")");
    }
    line[pos] = '\0';
    LogWriteLine(ctx, line, pos);
}

static bool MarkPathSeen(UninstCtx& ctx, const char* p) {
    TUint32 h = 2166136261U;
    for (int i = 0; p[i]; i++) {
        h ^= (TUint8)ToLowerAscii(p[i]);
        h *= 16777619U;
    }
    for (TInt i = 0; i < ctx.seenCount; i++) {
        if (ctx.seen[i] == h) return false;
    }
    if (ctx.seenCount < 64) ctx.seen[ctx.seenCount++] = h;
    return true;
}

static bool IsProtectedUid(TUint32 uid) {
    return uid < 0x20000000U ||
           uid == 0x200170BBU || uid == 0x200159D9U ||
           uid == 0xE0000BB9U || uid == 0xE0000BBAU;
}

static bool IsSafeTargetPath(const char* p) {
    if (!p || !p[0] || p[1] != ':' || p[2] != '\\' || !p[3]) return false;
    char d = ToLowerAscii(p[0]);
    if (d != 'c' && d != 'd' && d != 'e' && d != 'f') return false;
    if (StartsWithCI(p + 2, "\\patches\\")) return false;
    if (StartsWithCI(p + 2, "\\sys\\bin\\bb5helper")) return false;
    return true;
}

static void DeleteSingleFile(UninstCtx& ctx, RFs& fs, const TDesC16& path) {
    if (ctx.dryRun) {
        PrintPath16(ctx, "DRY-DEL", path, 0, false);
        return;
    }
    fs.SetAtt(path, 0, 0x07); /* clear ReadOnly | Hidden | System */
    TInt r = fs.Delete(path);
    if (r == KErrNone) {
        ctx.deleted++;
        PrintPath16(ctx, "DEL", path, 0, false);
    } else if (r != KErrNotFound) {
        ctx.failed++;
        PrintPath16(ctx, "ERR-DEL", path, r, true);
    }
}

static void RemoveTreeRecursive(UninstCtx& ctx, RFs& fs, const TDesC16& dirPath, int depth) {
    if (depth > 8) return;
    TBuf16<256> match;
    const TText16* dptr = dirPath.Ptr();
    TInt dlen = dirPath.Length();
    TInt pos = 0;
    for (TInt i = 0; i < dlen && pos < 252; i++) match.iBuf[pos++] = dptr[i];
    if (pos > 0 && match.iBuf[pos - 1] != '\\') match.iBuf[pos++] = '\\';
    TInt baseDirLen = pos;
    match.iBuf[pos++] = '*';
    match.iBuf[pos] = 0;
    match.SetLength(pos);

    RDir dir;
    if (dir.Open(fs, match, 0x3F) != KErrNone) return;

    TEntry entry;
    while (dir.Read(entry) == KErrNone) {
        TInt nlen = entry.iName.Length();
        const TText16* nptr = entry.iName.Ptr();
        if (nlen == 0) continue;
        if (nlen == 1 && nptr[0] == '.') continue;
        if (nlen == 2 && nptr[0] == '.' && nptr[1] == '.') continue;

        TBuf16<256> child;
        AppendPath16(child, match.iBuf, baseDirLen, nptr, nlen);
        if ((entry.iAtt & 0x10) != 0 || entry.IsDir()) {
            RemoveTreeRecursive(ctx, fs, child, depth + 1);
        } else {
            DeleteSingleFile(ctx, fs, child);
        }
    }
    dir.Close();

    /* Strip trailing '*' from match to form "<dir>\" for RmDir */
    match.iBuf[baseDirLen] = 0;
    match.SetLength(baseDirLen);

    if (ctx.dryRun) {
        PrintPath16(ctx, "DRY-RMDIR", match, 0, false);
    } else {
        TInt r = fs.RmDir(match);
        if (r == KErrNone) {
            PrintPath16(ctx, "RMDIR", match, 0, false);
        } else if (r != KErrNotFound) {
            PrintPath16(ctx, "ERR-RMDIR", match, r, true);
        }
    }
}

static bool IsValidPathChar(TUint8 c) {
    if (c < 0x20 || c >= 0x7F) return false;
    if (c == '*' || c == '?' || c == '<' || c == '>' || c == '|' || c == '"') return false;
    return true;
}

static void CheckAndDeleteHash(UninstCtx& ctx, RFs& fs, const char* path) {
    char d = ToLowerAscii(path[0]);
    if ((d == 'c' || d == 'd' || d == 'e' || d == 'f') &&
        StartsWithCI(path + 2, "\\sys\\bin\\")) {
        const char* base = path + 11;
        if (*base) {
            char hashPath[260];
            int p = 0;
            const char* pfx = "C:\\sys\\hash\\";
            while (*pfx) hashPath[p++] = *pfx++;
            while (*base && p < 255) hashPath[p++] = *base++;
            hashPath[p] = '\0';
            if (MarkPathSeen(ctx, hashPath)) {
                TBuf16<256> hp16;
                BuildPath16(hp16, hashPath);
                DeleteSingleFile(ctx, fs, hp16);
            }
        }
    }
}

static void HandleFoundPath(UninstCtx& ctx, RFs& fs, const char* path, int plen) {
    if (plen < 4 || !IsSafeTargetPath(path)) return;
    if (!MarkPathSeen(ctx, path)) return;
    TBuf16<256> p16;
    BuildPath16(p16, path);
    DeleteSingleFile(ctx, fs, p16);
    CheckAndDeleteHash(ctx, fs, path);
}

static int ExtractCardLen(const TUint8* buf, TInt i, TInt len) {
    if (i >= 1 && (buf[i - 1] & 0x03) == 0) {
        int n = buf[i - 1] >> 2;
        if (n >= 5 && n < 64 && i + n <= len) {
            for (int k = 0; k < n; k++) {
                if (!IsValidPathChar(buf[i + k])) return -1;
            }
            return n;
        }
    }
    if (i >= 2 && (buf[i - 2] & 0x03) == 1) {
        TUint32 val = ((TUint32)buf[i - 2] | ((TUint32)buf[i - 1] << 8)) >> 2;
        if ((val & 1U) == 0) {
            int n = (int)(val >> 1);
            if (n >= 64 && n < 250 && i + n <= len) {
                for (int k = 0; k < n; k++) {
                    if (!IsValidPathChar(buf[i + k])) return -1;
                }
                return n;
            }
        }
    }
    return -1;
}

static void ProcessRegFile(UninstCtx& ctx, RFs& fs, const TDesC16& regPath) {
    RFile f;
    TInt r = f.Open(fs, regPath, EFileRead | EFileShareAny);
    if (r != KErrNone) {
        PrintPath16(ctx, "ERR-OPEN-REG", regPath, r, true);
        return;
    }

    TInt fsize = 0;
    if (f.Size(fsize) != KErrNone || fsize <= 0) {
        f.Close();
        return;
    }
    PrintPath16(ctx, "REG", regPath, fsize, true);

    TUint8 buf[1024];
    TInt keep = 0;
    bool eof = false;

    while (!eof) {
        TInt space = (TInt)sizeof(buf) - keep;
        TPtr8 ptr(buf + keep, 0, space);
        r = f.Read(ptr);
        if (r != KErrNone) break;
        TInt got = ptr.Length();
        if (got < space) eof = true;

        TInt len = keep + got;
        if (len < 4) break;
        TInt scanLimit = eof ? (len - 4) : (len - 520);
        if (scanLimit < 0) scanLimit = 0;

        TInt i = 0;
        while (i < scanLimit) {
            char dl = ToLowerAscii((char)buf[i]);
            if ((dl == 'c' || dl == 'd' || dl == 'e' || dl == 'f') &&
                buf[i + 1] == ':' && buf[i + 2] == '\\' && IsValidPathChar(buf[i + 3])) {
                char path[256];
                int plen = 0;
                TInt j = i;
                int cardLen = ExtractCardLen(buf, i, len);
                if (cardLen > 0) {
                    for (int k = 0; k < cardLen; k++) path[plen++] = (char)buf[i + k];
                    j = i + cardLen;
                } else {
                    while (j < len && plen < 250 && IsValidPathChar(buf[j])) {
                        path[plen++] = (char)buf[j++];
                    }
                }
                path[plen] = '\0';
                HandleFoundPath(ctx, fs, path, plen);
                i = j;
                continue;
            }

            if (i + 8 <= len &&
                (dl == 'c' || dl == 'd' || dl == 'e' || dl == 'f') &&
                buf[i + 1] == 0 && buf[i + 2] == ':' && buf[i + 3] == 0 &&
                buf[i + 4] == '\\' && buf[i + 5] == 0 &&
                IsValidPathChar(buf[i + 6]) && buf[i + 7] == 0) {
                char path[256];
                int plen = 0;
                TInt j = i;
                while (j + 1 < len && plen < 250 && IsValidPathChar(buf[j]) && buf[j + 1] == 0) {
                    path[plen++] = (char)buf[j];
                    j += 2;
                }
                path[plen] = '\0';
                HandleFoundPath(ctx, fs, path, plen);
                i = j;
                continue;
            }
            i++;
        }

        if (eof) break;
        keep = len - i;
        if (keep > 520) keep = 520;
        for (TInt k = 0; k < keep; k++) buf[k] = buf[len - keep + k];
    }
    f.Close();
}

static void KillTargetProcesses(UninstCtx& ctx, TUint32 targetUid) {
    if (ctx.dryRun || targetUid == 0) return;
    TFindProcess fp;
    TBuf<256> name;
    bool killed = false;
    while (fp.Next(name) == KErrNone) {
        RProcess proc;
        if (proc.Open(name, EOwnerProcess) == KErrNone) {
            if (proc.SecureId() == targetUid) {
                PrintPath16(ctx, "KILL-PROC", name, 0, false);
                proc.Kill(0);
                killed = true;
            }
            proc.Close();
        }
    }
    if (killed) User::After(250000);
}

static void CleanupRegistryAndPrivate(UninstCtx& ctx, RFs& fs, TUint32 targetUid) {
    if (targetUid == 0) return;
    char uidHex[9];
    FormatHexLower(targetUid, uidHex);

    const char drives[4] = { 'C', 'E', 'F', 'D' };
    TBuf16<256> tmpPath;

    for (int d = 0; d < 4; d++) {
        char regDirBuf[96];
        int p = 0;
        regDirBuf[p++] = drives[d];
        const char* mid = ":\\sys\\install\\sisregistry\\";
        while (*mid) regDirBuf[p++] = *mid++;
        for (int k = 0; k < 8; k++) regDirBuf[p++] = uidHex[k];
        regDirBuf[p++] = '\\';
        regDirBuf[p++] = '*';
        regDirBuf[p] = '\0';

        BuildPath16(tmpPath, regDirBuf);

        RDir rdir;
        if (rdir.Open(fs, tmpPath, 0x3F) == KErrNone) {
            TEntry entry;
            TInt dirPrefixLen = tmpPath.Length() - 1;
            while (rdir.Read(entry) == KErrNone) {
                TInt nlen = entry.iName.Length();
                const TText16* nptr = entry.iName.Ptr();
                if (nlen > 0 && EndsWithCI(nptr, nlen, ".reg")) {
                    TBuf16<256> regFile;
                    AppendPath16(regFile, tmpPath.Ptr(), dirPrefixLen, nptr, nlen);
                    ProcessRegFile(ctx, fs, regFile);
                }
            }
            rdir.Close();

            regDirBuf[p - 2] = '\0'; /* strip \* */
            BuildPath16(tmpPath, regDirBuf);
            RemoveTreeRecursive(ctx, fs, tmpPath, 0);
        }

        char privBuf[64];
        p = 0;
        privBuf[p++] = drives[d];
        const char* pmid = ":\\private\\";
        while (*pmid) privBuf[p++] = *pmid++;
        for (int k = 0; k < 8; k++) privBuf[p++] = uidHex[k];
        privBuf[p] = '\0';
        BuildPath16(tmpPath, privBuf);
        RemoveTreeRecursive(ctx, fs, tmpPath, 0);
    }
}

static TUint32 ParseHexAscii(const char* s, int* outDigits) {
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
    TUint32 val = 0;
    int d = 0;
    while (*s && d < 8) {
        char c = *s++;
        if (c >= '0' && c <= '9') val = (val << 4) | (TUint32)(c - '0');
        else if (c >= 'a' && c <= 'f') val = (val << 4) | (TUint32)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') val = (val << 4) | (TUint32)(c - 'A' + 10);
        else break;
        d++;
    }
    if (outDigits) *outDigits = d;
    return val;
}

static void ListDirPattern(UninstCtx& ctx, RFs& fs, const char* pat) {
    TBuf16<256> p16;
    BuildPath16(p16, pat);
    RDir dir;
    TInt r = dir.Open(fs, p16, 0x3F);
    if (r != KErrNone) {
        PrintPath16(ctx, "ERR-LS", p16, r, true);
        return;
    }
    TEntry entry;
    while (dir.Read(entry) == KErrNone) {
        char line[340];
        int pos = 0;
        pos = FmtStr(line, pos, sizeof(line), "[BB5HELPER] LS ");
        TInt nlen = entry.iName.Length();
        if (nlen > 200) nlen = 200;
        const TText16* nptr = entry.iName.Ptr();
        for (TInt i = 0; i < nlen; i++) {
            TText16 c = nptr[i];
            line[pos++] = (c >= 0x20 && c < 0x7F) ? (char)c : '?';
        }
        pos = FmtStr(line, pos, sizeof(line), (entry.iAtt & 0x10) ? " [DIR]" : " sz=");
        if (!(entry.iAtt & 0x10)) pos = FmtInt(line, pos, sizeof(line), entry.iSize);
        pos = FmtStr(line, pos, sizeof(line), " att=");
        pos = FmtInt(line, pos, sizeof(line), (TInt)entry.iAtt);
        line[pos] = '\0';
        LogWriteLine(ctx, line, pos);
    }
    dir.Close();
}

static bool ExecuteJobLine(UninstCtx& ctx, RFs& fs, const char* line, int len,
                           TUint32& targetUid, bool& stop) {
    if (len <= 0) return true;
    if (StartsWithCI(line, "END") && (len == 3 || line[3] <= ' ')) {
        stop = true;
        return true;
    }
    if (StartsWithCI(line, "DRY=")) {
        ctx.dryRun = (line[4] == '1');
        return true;
    }
    if (StartsWithCI(line, "LS=")) {
        ListDirPattern(ctx, fs, line + 3);
        return true;
    }
    if (StartsWithCI(line, "UID=")) {
        int d = 0;
        TUint32 u = ParseHexAscii(line + 4, &d);
        if (d > 0) {
            if (IsProtectedUid(u)) {
                char m[64];
                int mp = FmtStr(m, 0, sizeof(m), "[BB5HELPER] Refusing protected UID");
                LogWriteLine(ctx, m, mp);
                return false;
            }
            targetUid = u;
            KillTargetProcesses(ctx, targetUid);
        }
        return true;
    }
    if (StartsWithCI(line, "DEL=")) {
        HandleFoundPath(ctx, fs, line + 4, len - 4);
        return true;
    }
    return true;
}

static TInt RunJobFile(UninstCtx& ctx, RFs& fs, const TDesC16& jobPath) {
    RFile jf;
    TInt r = jf.Open(fs, jobPath, EFileRead | EFileShareAny);
    if (r != KErrNone) {
        PrintPath16(ctx, "ERR-OPEN-JOB", jobPath, r, true);
        return r;
    }

    TUint32 targetUid = 0;
    TUint8 rbuf[512];
    char line[280];
    int lpos = 0;
    bool aborted = false;
    bool stop = false;

    for (;;) {
        TPtr8 ptr(rbuf, 0, sizeof(rbuf));
        if (jf.Read(ptr) != KErrNone || ptr.Length() == 0) break;
        for (TInt i = 0; i < ptr.Length(); i++) {
            char c = (char)rbuf[i];
            if (c == '\r') continue;
            if (c == '\n') {
                line[lpos] = '\0';
                if (!ExecuteJobLine(ctx, fs, line, lpos, targetUid, stop)) {
                    aborted = true;
                    break;
                }
                if (stop) break;
                lpos = 0;
            } else if (lpos < (int)sizeof(line) - 1) {
                line[lpos++] = c;
            }
        }
        if (aborted || stop) break;
    }
    if (!aborted && !stop && lpos > 0) {
        line[lpos] = '\0';
        if (!ExecuteJobLine(ctx, fs, line, lpos, targetUid, stop)) aborted = true;
    }
    jf.Close();
    if (aborted) return KErrPermissionDenied;

    CleanupRegistryAndPrivate(ctx, fs, targetUid);
    return KErrNone;
}

static bool MatchWord16(const TText16* ptr, TInt i, TInt len, const char* w) {
    int k = 0;
    while (w[k]) {
        if (i + k >= len || ptr[i + k] != (TText16)(TUint8)w[k]) return false;
        k++;
    }
    return (i + k == len || ptr[i + k] <= ' ');
}

extern "C" TInt E32Main() {
    UninstCtx ctx;
    ctx.deleted = 0;
    ctx.failed = 0;
    ctx.dryRun = false;
    ctx.hasLog = false;
    ctx.seenCount = 0;

    RFs fs;
    TInt cerr = fs.Connect();
    if (cerr == KErrNone) {
        TInt lr = ctx.logFile.Replace(fs, KOutLogPath, EFileWrite | EFileShareAny);
        if (lr != KErrNone) lr = ctx.logFile.Replace(fs, KOutLogPath, EFileWrite);
        if (lr == KErrNone) ctx.hasLog = true;
    }

    TBuf16<256> cmdLine;
    User::CommandLine(cmdLine);

    TInt len = cmdLine.Length();
    const TText16* ptr = cmdLine.Ptr();
    TInt i = 0;
    while (i < len && ptr[i] <= ' ') i++;

    TInt rc = KErrNone;
    if (cerr != KErrNone) {
        RDebug::Printf("[BB5HELPER] RFs::Connect failed err=%d\n", cerr);
        return cerr;
    }

    if (MatchWord16(ptr, i, len, "job")) {
        i += 3;
        while (i < len && ptr[i] <= ' ') i++;
        TPtrC16 jpath(ptr + i, len - i);
        rc = RunJobFile(ctx, fs, jpath);
    } else {
        if (MatchWord16(ptr, i, len, "uninstall")) {
            i += 9;
            while (i < len && ptr[i] <= ' ') i++;
        }
        if (MatchWord16(ptr, i, len, "--dry-run")) {
            ctx.dryRun = true;
            i += 9;
            while (i < len && ptr[i] <= ' ') i++;
        }
        if (i + 2 <= len && ptr[i] == '0' && (ptr[i + 1] == 'x' || ptr[i + 1] == 'X')) i += 2;

        TUint32 targetUid = 0;
        int digits = 0;
        while (i < len && IsHex(ptr[i]) && digits < 8) {
            targetUid = (targetUid << 4) | HexVal(ptr[i++]);
            digits++;
        }

        if (digits == 0 || IsProtectedUid(targetUid)) {
            char m[64];
            int mp = FmtStr(m, 0, sizeof(m), "[BB5HELPER] Refusing protected/invalid UID");
            LogWriteLine(ctx, m, mp);
            rc = KErrPermissionDenied;
        } else {
            char uidHex[9];
            FormatHexLower(targetUid, uidHex);
            char m[80];
            int mp = FmtStr(m, 0, sizeof(m), "[BB5HELPER] Target UID=0x");
            mp = FmtStr(m, mp, sizeof(m), uidHex);
            mp = FmtStr(m, mp, sizeof(m), " dry_run=");
            mp = FmtInt(m, mp, sizeof(m), ctx.dryRun ? 1 : 0);
            LogWriteLine(ctx, m, mp);

            KillTargetProcesses(ctx, targetUid);
            CleanupRegistryAndPrivate(ctx, fs, targetUid);
            rc = (ctx.failed == 0) ? KErrNone : KErrGeneral;
        }
    }

    {
        char m[64];
        int mp = FmtStr(m, 0, sizeof(m), "[BB5HELPER] DONE deleted=");
        mp = FmtInt(m, mp, sizeof(m), ctx.deleted);
        mp = FmtStr(m, mp, sizeof(m), " failed=");
        mp = FmtInt(m, mp, sizeof(m), ctx.failed);
        LogWriteLine(ctx, m, mp);
    }

    if (ctx.hasLog) ctx.logFile.Close();
    fs.Close();
    return rc;
}
