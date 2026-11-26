/*
 * crt0_main.cpp — Optional POSIX main(argc, argv) -> E32Main() bridge
 * Linked from libsymbiancrt0.a only when the target does not define E32Main().
 * SPDX-License-Identifier: GPL-2.0-only
 */

#include "symbian_defs.h"

int main(int argc, char** argv);

extern "C" TInt E32Main() {
    TBuf16<256> cmdLine;
    User::CommandLine(cmdLine);

    static char arg_buf[512];
    static char* argv_ptrs[32];
    int argc = 0;
    argv_ptrs[argc++] = const_cast<char*>("app.exe");

    TInt len = cmdLine.Length();
    const TText16* ptr = cmdLine.Ptr();
    int out_pos = 0;
    TInt i = 0;
    while (i < len && argc < 31 && out_pos < (int)sizeof(arg_buf) - 2) {
        while (i < len && ptr[i] <= ' ') i++;
        if (i >= len) break;
        argv_ptrs[argc++] = &arg_buf[out_pos];
        while (i < len && ptr[i] > ' ' && out_pos < (int)sizeof(arg_buf) - 2) {
            arg_buf[out_pos++] = (char)(ptr[i++] & 0x7F);
        }
        arg_buf[out_pos++] = '\0';
    }
    argv_ptrs[argc] = NULL;

    return (TInt)main(argc, argv_ptrs);
}
