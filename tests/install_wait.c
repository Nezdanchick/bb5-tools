/* SPDX-License-Identifier: GPL-2.0-only */
/* Compile with -ffunction-sections -fdata-sections -Wl,--gc-sections -Iinclude */
#include "../src/bb5_trk.c"
#include <assert.h>
#include <sys/wait.h>

static void reply(int fd, uint8_t cmd, uint8_t token)
{
    uint8_t payload[] = { cmd, token, 0 }, frame[64];
    size_t n = bb5_trk_encode_frame_ext(payload, sizeof(payload), frame, sizeof(frame), true);
    assert(n && write(fd, frame, n) == (ssize_t)n);
}

int main(void)
{
    int fd[2], status;
    uint8_t buf[128];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0);
    bb5_trk_t trk = {.tty_fd = fd[0], .transport = TRK_TRANSPORT_TTY, .use_ost_framing = true};
    pid_t pid = fork();
    assert(pid >= 0);
    if (!pid) {
        close(fd[0]);
        reply(fd[1], TRK_CMD_REPLY_ACK, 6);
        reply(fd[1], 0xa1, 7);
        sleep(31);
        reply(fd[1], TRK_CMD_REPLY_ACK, 7);
        _exit(0);
    }
    int64_t start = trk_monotonic_ms();
    assert(trk_wait_install(&trk, 7, buf, sizeof(buf), SWINSTALL_TIMEOUT_MS) == 3);
    assert(trk_monotonic_ms() - start >= 30000 && buf[1] == 7 && buf[2] == 0);
    assert(waitpid(pid, &status, 0) == pid && status == 0);
    start = trk_monotonic_ms();
    assert(trk_wait_install(&trk, 8, buf, sizeof(buf), 120) < 0);
    assert(trk_monotonic_ms() - start >= 120);
    reply(fd[1], TRK_CMD_REPLY_NAK, 8);
    assert(trk_wait_install(&trk, 8, buf, sizeof(buf), 1000) < 0);
    close(fd[1]);
    assert(trk_wait_install(&trk, 9, buf, sizeof(buf), 1000) < 0);
    close(fd[0]);
    puts("PASS late install ACK, stale reply, notification, timeout, NAK and disconnect");
}
