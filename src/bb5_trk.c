/*
 * bb5_trk.c — Symbian MetroTRK 3.5 Protocol Implementation for Nokia BB5
 * Communicates with App TRK over USB serial (CDC-ACM) matching Nokia Qt Creator (runonphone).
 * Supports:
 *   - Automatic Nokia USB serial port detection (second port first)
 *   - Raw HDLC framing with SLIP 0x7D escaping (CDC ACM direct)
 *   - Optional MIPI OST (0x0190) framing for Nokia Suite virtual ports
 *   - Full handshake (Ping → Disconnect → SupportMask → CpuType → Versions → Connect)
 *   - File upload (TrkOpenFile 0x4A, TrkWriteFile 0x48, TrkCloseFile 0x4B)
 *   - Silent SIS/SISX installation (TrkInstallFile 0x4D)
 *   - Process launching and resuming (TrkCreateItem 0x40 → TrkContinue 0x18)
 *   - Live log streaming: Symbian RDebug traces (0x0102), console prints (0xD1),
 *     and crash telemetry (0x90 KERN-EXEC / USER panics).
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <termios.h>
#include <signal.h>
#include <time.h>
#include <glob.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <limits.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <arpa/inet.h>

#include "bb5_trk.h"
#include "bb5_common.h"

static volatile bool g_trk_running = true;

static void trk_sigint_handler(int sig)
{
    (void)sig;
    g_trk_running = false;
}

/* ========================================================================= */
/* Debug hex-dump helpers                                                     */
/* ========================================================================= */

static const char *trk_cmd_name(uint8_t code)
{
    switch (code) {
    case TRK_CMD_PING:          return "Ping";
    case TRK_CMD_CONNECT:       return "Connect";
    case TRK_CMD_DISCONNECT:    return "Disconnect";
    case TRK_CMD_VERSIONS:      return "Versions";
    case TRK_CMD_SUPPORT_MASK:  return "SupportMask";
    case TRK_CMD_CPU_TYPE:      return "CpuType";
    case TRK_CMD_READ_MEMORY:   return "ReadMemory";
    case TRK_CMD_WRITE_MEMORY:  return "WriteMemory";
    case TRK_CMD_READ_REGISTERS:return "ReadRegs";
    case TRK_CMD_RESUME:        return "Continue";
    case TRK_CMD_STOP:          return "Stop";
    case TRK_CMD_CREATE_PROCESS:return "CreateProcess";
    case TRK_CMD_OPEN_FILE:     return "OpenFile";
    case TRK_CMD_CLOSE_FILE:    return "CloseFile";
    case TRK_CMD_WRITE_FILE_CHUNK: return "WriteFile";
    case TRK_CMD_READ_FILE_CHUNK:  return "ReadFile";
    case TRK_CMD_INSTALL_SILENT:return "InstallSilent";
    case TRK_CMD_INSTALL_UI:    return "InstallUI";
    case TRK_CMD_REPLY_ACK:     return "ACK";
    case TRK_CMD_REPLY_NAK:     return "NAK";
    case TRK_CMD_NOTIFY_STOPPED:return "NotifyStopped";
    case TRK_CMD_NOTIFY_EXCEPTION: return "NotifyException";
    case TRK_CMD_NOTIFY_INTERNAL_ERROR: return "NotifyInternalError";
    case TRK_CMD_WRITE_FILE:    return "DSWriteFile";
    case 0xA0:                  return "NotifyCreated";
    case 0xA1:                  return "NotifyDeleted";
    case 0xA2:                  return "NotifyProcStarted";
    case 0xA6:                  return "NotifyProcStandby";
    case 0xA7:                  return "NotifyProcReset";
    default:                    return "???";
    }
}

static const char *trk_error_name(uint8_t err)
{
    switch (err) {
    case 0x00: return "No error";
    case 0x01: return "Generic CWDS error";
    case 0x02: return "Unexpected packet size";
    case 0x03: return "Internal CWDS error";
    case 0x04: return "Escape followed by frame flag";
    case 0x05: return "Bad FCS in packet";
    case 0x06: return "Packet too long";
    case 0x07: return "Sequence ID gap";
    case 0x10: return "Command not supported";
    case 0x11: return "Command param out of range";
    case 0x12: return "Option not supported";
    case 0x13: return "Invalid memory range";
    case 0x14: return "Invalid register range";
    case 0x15: return "Exception in CWDS";
    case 0x16: return "Target running (not stopped)";
    case 0x20: return "General OS error";
    case 0x21: return "Invalid process";
    case 0x22: return "Invalid thread";
    default:   return "Unknown error";
    }
}

static void trk_hexdump(const char *prefix, const uint8_t *data, size_t len,
                         uint8_t cmd_code, uint8_t token)
{
    fprintf(stderr, "[%s cmd=0x%02X(%s) tok=0x%02X len=%zu",
            prefix, cmd_code, trk_cmd_name(cmd_code), token, len);
    if ((cmd_code == TRK_CMD_REPLY_NAK || cmd_code == TRK_CMD_REPLY_ACK) && len >= 3) {
        if (cmd_code == TRK_CMD_REPLY_NAK || data[2] != TRK_ERR_NONE)
            fprintf(stderr, " err=0x%02X(%s)", data[2], trk_error_name(data[2]));
    }
    fprintf(stderr, "]");
    for (size_t i = 0; i < len; i++)
        fprintf(stderr, " %02X", data[i]);
    fputc('\n', stderr);
}

static void trk_hexdump_raw(const char *prefix, const uint8_t *data, size_t len)
{
    fprintf(stderr, "[%s RAW %zu bytes]", prefix, len);
    size_t show = len > 80 ? 80 : len;
    for (size_t i = 0; i < show; i++)
        fprintf(stderr, " %02X", data[i]);
    if (len > show)
        fprintf(stderr, " ...");
    fputc('\n', stderr);
}

/* Emit a human-readable breakdown of a decoded TRK reply for troubleshooting.
   resp is the decoded payload: [command, token, data...]. */
static void trk_report_reply(const char *where, const uint8_t *resp, int len)
{
    if (len < 1) {
        fprintf(stderr, "[!] %s: no response received (timeout or link dropped).\n", where);
        return;
    }
    fprintf(stderr, "[!] %s: reply opcode=0x%02X (%s)", where, resp[0],
            len >= 1 ? trk_cmd_name(resp[0]) : "?");
    if (len >= 2)
        fprintf(stderr, " token=0x%02X", resp[1]);
    if (len >= 3)
        fprintf(stderr, " error=0x%02X (%s)", resp[2], trk_error_name(resp[2]));
    fprintf(stderr, " len=%d", len);
    fprintf(stderr, "\n[!] %s: RX:", where);
    for (int i = 0; i < len; i++)
        fprintf(stderr, " %02X", resp[i]);
    fputc('\n', stderr);
}

/* ========================================================================= */
/* 1. Framing: SLIP / HDLC with 1-byte complemented checksum (FCS)            */
/*    Strictly per trkutils.cpp frameMessage() / extractResult()               */
/* ========================================================================= */

size_t bb5_trk_encode_frame_ext(const uint8_t *payload, size_t payload_len,
                                uint8_t *out_frame, size_t max_out_len,
                                bool ost_framing)
{
    if (!payload || !out_frame || payload_len > TRK_MAX_PAYLOAD) return 0;

    uint8_t hdlc[TRK_MAX_FRAME];
    size_t hdlc_idx = 0;

    /*
     * trkutils.cpp frameMessage():
     *   1. Build unframed body: [command, token, data..., checksum]
     *   2. checksum = 255 - (sum_of_body_bytes & 0xFF)
     *   3. Apply byte-stuffing (encode7d) to the whole body INCLUDING checksum
     *   4. Wrap in 0x7E delimiters
     */

    /* Step 1-2: compute checksum over payload bytes */
    uint8_t sum = 0;
    for (size_t i = 0; i < payload_len; i++)
        sum += payload[i];
    uint8_t fcs = (uint8_t)(0xFF - (sum & 0xFF));

    /* Step 3: 0x7E start delimiter */
    hdlc[hdlc_idx++] = TRK_DELIMITER;

    /* Step 3: byte-stuff payload + checksum */
    for (size_t i = 0; i < payload_len; i++) {
        uint8_t b = payload[i];
        if (b == TRK_DELIMITER || b == TRK_ESCAPE) {
            hdlc[hdlc_idx++] = TRK_ESCAPE;
            hdlc[hdlc_idx++] = b ^ TRK_XOR;
        } else {
            hdlc[hdlc_idx++] = b;
        }
    }

    /* checksum byte also gets escaped */
    if (fcs == TRK_DELIMITER || fcs == TRK_ESCAPE) {
        hdlc[hdlc_idx++] = TRK_ESCAPE;
        hdlc[hdlc_idx++] = fcs ^ TRK_XOR;
    } else {
        hdlc[hdlc_idx++] = fcs;
    }

    /* Step 4: 0x7E end delimiter */
    hdlc[hdlc_idx++] = TRK_DELIMITER;

    if (!ost_framing) {
        if (max_out_len < hdlc_idx) return 0;
        memcpy(out_frame, hdlc, hdlc_idx);
        return hdlc_idx;
    }

    /*
     * OST encapsulation per trkutils.cpp frameMessage():
     * [0x01, 0x90, len_hi, len_lo] + HDLC Frame (0x7E..0x7E)
     * where length is the exact byte size of the enclosed HDLC frame.
     */
    if (max_out_len < hdlc_idx + 4) return 0;
    out_frame[0] = TRK_OST_FLAG_BYTE; /* 0x01 */
    out_frame[1] = TRK_OST_PROT_TRK;  /* 0x90 */
    out_frame[2] = (uint8_t)((hdlc_idx >> 8) & 0xFF);
    out_frame[3] = (uint8_t)(hdlc_idx & 0xFF);
    memcpy(&out_frame[4], hdlc, hdlc_idx);

    return hdlc_idx + 4;
}

size_t bb5_trk_encode_frame(const uint8_t *payload, size_t payload_len,
                            uint8_t *out_frame, size_t max_out_len)
{
    return bb5_trk_encode_frame_ext(payload, payload_len, out_frame, max_out_len, false);
}

/*
 * Decode a 0x7E-delimited HDLC frame.
 * Per trkutils.cpp extractResult():
 *   1. Strip leading and trailing 0x7E
 *   2. Apply decode7d (un-escape: 0x7D XX → XX ^ 0x20)
 *   3. Verify checksum: sum of ALL decoded bytes (including checksum) == 0xFF
 *   4. Return code, token, data (excluding checksum byte)
 */
bool bb5_trk_decode_frame(const uint8_t *raw_data, size_t raw_len,
                          uint8_t *payload_out, size_t *payload_len_out)
{
    if (!raw_data || !payload_out || !payload_len_out || raw_len < 4) return false;
    if (raw_data[0] != TRK_DELIMITER || raw_data[raw_len - 1] != TRK_DELIMITER)
        return false;

    /* Step 1-2: decode7d on content between delimiters */
    size_t out_idx = 0;
    bool in_escape = false;
    uint8_t sum = 0;

    for (size_t i = 1; i < raw_len - 1; i++) {
        uint8_t b = raw_data[i];
        if (b == TRK_ESCAPE) {
            if (in_escape) return false;
            in_escape = true;
            continue;
        }
        if (in_escape) {
            b ^= TRK_XOR;
            in_escape = false;
        }
        if (out_idx >= TRK_MAX_PAYLOAD) return false;
        payload_out[out_idx++] = b;
        sum += b;
    }

    if (in_escape || out_idx < 3) return false;

    /* Step 3: checksum verification per trkutils.cpp:
     *   sum of all decoded bytes (including checksum) should == 0xFF.
     *   Qt logs but does not discard on failure. We do the same. */
    if (sum != 0xFF)
        fprintf(stderr, "[TRK] *** CHECKSUM ERROR: sum=0x%02X (expected 0xFF)\n", sum);

    /* Step 4: exclude the checksum byte from returned payload */
    *payload_len_out = out_idx - 1;
    return true;
}

/* ========================================================================= */
/* 2. TTY Serial Configuration — STRICTLY for Linux CDC ACM                   */
/*    Per trkdevice.cpp open() + mandatory DTR/RTS + 115200 raw mode           */
/* ========================================================================= */

static int trk_configure_tty(int fd)
{
    struct termios tio;
    memset(&tio, 0, sizeof(tio));

    if (tcgetattr(fd, &tio) != 0) {
        perror("[!] tcgetattr failed");
        return -1;
    }

    /* ---- Match Qt Creator (trkdevice.cpp lines 994-1004) strictly ----
       CREAD | CLOCAL, 8N1, raw mode, disable flow control and signal/echo mangling.
       Linux cdc-acm driver asserts DTR/RTS automatically on open().
       Do NOT touch cfsetispeed/cfsetospeed or ioctl(TIOCMSET) because redundant
       USB control transfers glitch the Symbian ECACM state machine. */
    tio.c_cflag &= ~(CSIZE | PARENB | CSTOPB | CRTSCTS | HUPCL);
    tio.c_cflag |= (CS8 | CREAD | CLOCAL);

    /* ---- c_lflag: raw mode, no echo ---- */
    tio.c_lflag &= ~(ICANON | ECHO | ECHOE | ECHOK | ECHONL | ISIG);

    /* ---- c_iflag: no software flow control, no parity, no CR/NL mangling ---- */
    tio.c_iflag &= ~(INPCK | IGNPAR | PARMRK | ISTRIP | ICRNL | IXANY
                      | IXON | IXOFF | IGNBRK | BRKINT | INLCR | IGNCR);

    /* ---- c_oflag: no output processing ---- */
    tio.c_oflag &= ~OPOST;

    /* ---- Timing: non-blocking reads (used with select) ---- */
    tio.c_cc[VMIN]  = 0;
    tio.c_cc[VTIME] = 0;

    /* Disable special characters */
    tio.c_cc[VINTR] = _POSIX_VDISABLE;
    tio.c_cc[VQUIT] = _POSIX_VDISABLE;
    tio.c_cc[VSTART] = _POSIX_VDISABLE;
    tio.c_cc[VSTOP] = _POSIX_VDISABLE;
    tio.c_cc[VSUSP] = _POSIX_VDISABLE;

    if (tcsetattr(fd, TCSAFLUSH, &tio) != 0) {
        perror("[!] tcsetattr failed");
        return -1;
    }

    return 0;
}

/* Check the USB ancestry of a serial node. Linux resolves ttyACM links below
   .../<usb-interface>/tty/ttyACMx, so the USB VID is several parents up. */
static bool trk_is_nokia_serial_port(const char *port_path)
{
    const char *name = strrchr(port_path, '/');
    name = name ? name + 1 : port_path;
    char link_path[PATH_MAX], iface_path[PATH_MAX], usb_path[PATH_MAX];
    char value[32];
    snprintf(link_path, sizeof(link_path), "/sys/class/tty/%s/device", name);
    if (!realpath(link_path, iface_path)) return false;

    char file_path[PATH_MAX + 32];
    snprintf(usb_path, sizeof(usb_path), "%s", iface_path);
    for (;;) {
        snprintf(file_path, sizeof(file_path), "%s/idVendor", usb_path);
        FILE *f = fopen(file_path, "r");
        if (f) {
            bool nokia = fgets(value, sizeof(value), f) && strncasecmp(value, "0421", 4) == 0;
            fclose(f);
            if (nokia) return true;
        }
        char *separator = strrchr(usb_path, '/');
        if (!separator || separator == usb_path) break;
        *separator = '\0';
    }
    return false;
}

static int trk_serial_port_index(const char *port_path)
{
    const char *name = strrchr(port_path, '/');
    name = name ? name + 1 : port_path;
    const char *digit = name + strlen(name);
    while (digit > name && digit[-1] >= '0' && digit[-1] <= '9') digit--;
    return digit < name + strlen(name) ? atoi(digit) : -1;
}

static int trk_serial_port_priority(const char *port_path)
{
    const char *name = strrchr(port_path, '/');
    name = name ? name + 1 : port_path;
    char path[PATH_MAX];

    /* Check bInterfaceProtocol:
     * 0xFF = Vendor Specific (Nokia TRK / Diagnostic) -> priority 1000
     * 0x01 = AT commands (Modem) -> priority -1000 (never probe for TRK!)
     */
    snprintf(path, sizeof(path), "/sys/class/tty/%s/device/bInterfaceProtocol", name);
    FILE *f = fopen(path, "r");
    if (f) {
        char buf[32];
        if (fgets(buf, sizeof(buf), f)) {
            int proto = (int)strtol(buf, NULL, 16);
            fclose(f);
            if (proto == 0xFF) return 1000 + trk_serial_port_index(port_path);
            if (proto == 0x01) return -1000; /* AT modem */
        } else {
            fclose(f);
        }
    }

    return trk_serial_port_index(port_path);
}

/* ========================================================================= */
/* 3. Transport Open / Close                                                 */
/* ========================================================================= */

int bb5_trk_send_packet(bb5_trk_t *trk, const uint8_t *payload, size_t len);
int bb5_trk_recv_packet(bb5_trk_t *trk, uint8_t *out_payload, size_t max_len, int timeout_ms);
static int trk_recv_response(bb5_trk_t *trk, uint8_t token, uint8_t *resp,
                             size_t resp_cap, int timeout_ms);

/* TrkResult::errorCode() from Qt 4.7.3. */
static uint8_t trk_result_error_code(const uint8_t *result, int len)
{
    if (len < 2) return 0xFF;
    if (result[0] == TRK_CMD_REPLY_NAK) return 0xFF;
    if (len == 3 && result[2] != TRK_ERR_NONE) return result[2];
    return TRK_ERR_NONE;
}

/*
 * Qt Creator defaults serialFrame = true for ALL USB serial ports
 * (trkdevice.cpp DeviceContext::DeviceContext(), line 352).
 * OST framing (0x01 0x90 LEN_HI LEN_LO 7E...7E) is used by the
 * Symbian TRK USB driver for multiplexing TRK data and debug traces.
 *
 * Raw HDLC (bare 0x7E...0x7E) is only used over Bluetooth serial.
 */

/*
 * Attempt initial handshake with specified framing mode.
 * 1. Sends initial Ping (0x00, token 0x00) per Qt Creator sendTrkInitialPing().
 * 2. If Ping gets ACK 0x80, framing is verified.
 * 3. If Ping gets no ACK, attempts Connect (0x01, token 0x00).
 *
 * Returns:
 *   0  on valid ACK (0x80) with matching token 0x00
 *  -1  on timeout / invalid frame
 *  -2  if the port echoed the transmitted frame unchanged (e.g. AT modem)
 */
static int trk_try_connect_framing(bb5_trk_t *trk, bool use_ost)
{
    trk->use_ost_framing = use_ost;
    trk->rx_len = 0;
    trk->link_establishment = true;
    trk->seq_id = 0;
    tcflush(trk->tty_fd, TCIFLUSH);

    /* 1. Send initial Ping (0x00, token 0x00) per Qt Creator sendTrkInitialPing() */
    uint8_t cmd_ping[2] = { TRK_CMD_PING, 0x00 };
    uint8_t resp[TRK_MAX_PAYLOAD];
    if (bb5_trk_send_packet(trk, cmd_ping, sizeof(cmd_ping)) < 0)
        return -1;

    int len = trk_recv_response(trk, 0x00, resp, sizeof(resp), 2500);
    if (len >= 2) {
        /* Check for AT modem echo */
        if (resp[0] == cmd_ping[0] && resp[1] == cmd_ping[1]) {
            fprintf(stderr, "[!] Port %s echoed Ping unchanged — AT modem port, skipping.\n",
                    trk->tty_path);
            return -2;
        }
        if (resp[0] == TRK_CMD_REPLY_ACK) {
            fprintf(stderr, "[+] MetroTRK Ping ACK on %s (%s framing)\n",
                    trk->tty_path, trk->use_ost_framing ? "OST" : "raw HDLC");
            trk->seq_id = (uint8_t)(resp[1] + 1);
            trk->link_establishment = false;
            return 0;
        }
    }

    /* 2. If Ping had no ACK, attempt Connect (0x01, token 0x00) */
    uint8_t cmd_connect[2] = { TRK_CMD_CONNECT, 0x00 };
    if (bb5_trk_send_packet(trk, cmd_connect, sizeof(cmd_connect)) < 0) {
        trk->link_establishment = false;
        return -1;
    }

    len = trk_recv_response(trk, 0x00, resp, sizeof(resp), 2000);
    if (len < 2) {
        trk->link_establishment = false;
        return -1;
    }

    if (resp[0] == cmd_connect[0] && resp[1] == cmd_connect[1]) {
        fprintf(stderr, "[!] Port %s echoed Connect unchanged — AT modem port, skipping.\n",
                trk->tty_path);
        trk->link_establishment = false;
        return -2;
    }

    if (resp[0] == TRK_CMD_REPLY_ACK) {
        uint8_t err = (len >= 3) ? resp[2] : TRK_ERR_NONE;
        if (err == TRK_ERR_NONE) {
            fprintf(stderr, "[+] MetroTRK Connect ACK on %s (%s framing)\n",
                    trk->tty_path, trk->use_ost_framing ? "OST" : "raw HDLC");
            trk->seq_id = (uint8_t)(resp[1] + 1);
            trk->link_establishment = false;
            return 0;
        }
        fprintf(stderr, "[!] MetroTRK Connect ACK error 0x%02X (%s)\n",
                err, trk_error_name(err));
        trk->link_establishment = false;
        return -1;
    }

    if (resp[0] == TRK_CMD_REPLY_NAK) {
        uint8_t err = (len >= 3) ? resp[2] : 0xFF;
        fprintf(stderr, "[!] MetroTRK replied NAK: err=0x%02X (%s)\n",
                err, trk_error_name(err));
        trk->link_establishment = false;
        return -1;
    }

    trk->link_establishment = false;
    return -1;
}

static int trk_probe_port(bb5_trk_t *trk, const char *port_path)
{
    fprintf(stderr, "[*] Probing Nokia USB serial candidate %s\n", port_path);

    /* Open with O_NONBLOCK to avoid blocking on DCD in cdc_acm driver,
       then clear O_NONBLOCK after termios setup. */
    int fd = open(port_path, O_RDWR | O_NOCTTY | O_NONBLOCK);
    if (fd < 0) {
        if (errno == EACCES || errno == EPERM) {
            fprintf(stderr, "\n[!] Permission denied: cannot open %s\n"
                            "[i] Grant permissions: sudo chmod 666 %s\n\n",
                            port_path, port_path);
            return -2;
        }
        return -1;
    }

    /* Clear O_NONBLOCK now that the port is open */
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0)
        fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);

    if (trk_configure_tty(fd) < 0) {
        close(fd);
        return -1;
    }

    trk->transport = TRK_TRANSPORT_TTY;
    trk->tty_fd = fd;
    size_t path_len = strnlen(port_path, sizeof(trk->tty_path) - 1);
    memcpy(trk->tty_path, port_path, path_len);
    trk->tty_path[path_len] = '\0';
    trk->probing = true;
    trk->verbose = 1; /* enable hex dumps during handshake */

    /* USB serial (CDC-ACM) always uses MIPI OST framing (0x01 0x90).
       Raw HDLC is only used over Bluetooth RFCOMM ports. */
    bool is_usb_acm = (strstr(port_path, "ttyACM") != NULL || strstr(port_path, "usb-") != NULL);
    fprintf(stderr, "[*] Trying OST framing (0x01 0x90) on %s...\n", port_path);
    int rc = trk_try_connect_framing(trk, true);
    if (rc == 0) {
        trk->probing = false;
        return 0;
    }

    if (!is_usb_acm && rc != -2) {
        fprintf(stderr, "[*] OST framing got no ACK; trying raw HDLC (0x7E..0x7E) on %s...\n", port_path);
        rc = trk_try_connect_framing(trk, false);
        if (rc == 0) {
            trk->probing = false;
            return 0;
        }
    }

    trk->probing = false;
    fprintf(stderr, "[!] No valid App TRK Connect ACK on %s.\n", trk->tty_path);
    close(fd);
    trk->tty_fd = -1;
    return -1;
}

int bb5_trk_open(bb5_trk_t *trk, bb5_context_t *ctx, const char *preferred_port)
{
    signal(SIGINT, trk_sigint_handler);
    signal(SIGTERM, trk_sigint_handler);
    g_trk_running = true;
    memset(trk, 0, sizeof(*trk));
    trk->tty_fd = -1;
    trk->usb_ctx = ctx;

    char try_ports[32][128];
    int port_cnt = 0;

    if (preferred_port && preferred_port[0] != '\0' &&
        strcasecmp(preferred_port, "auto") != 0 && strcasecmp(preferred_port, "usb") != 0) {
        snprintf(try_ports[port_cnt++], sizeof(try_ports[0]), "%s", preferred_port);
    } else {
        /* Prefer stable Nokia by-id names, then enumerate serial nodes. */
        glob_t globbuf;
        const char *patterns[] = { "/dev/serial/by-id/*Nokia*", "/dev/ttyACM*", "/dev/ttyUSB*" };
        for (size_t p = 0; p < sizeof(patterns) / sizeof(patterns[0]); p++) {
            if (glob(patterns[p], 0, NULL, &globbuf) != 0) continue;
            for (size_t i = 0; i < globbuf.gl_pathc && port_cnt < 31; i++) {
                char resolved[128];
                if (realpath(globbuf.gl_pathv[i], resolved)) {
                    if (!trk_is_nokia_serial_port(resolved)) continue;
                    bool duplicate = false;
                    for (int j = 0; j < port_cnt; j++) if (!strcmp(try_ports[j], resolved)) duplicate = true;
                    if (!duplicate) snprintf(try_ports[port_cnt++], sizeof(try_ports[0]), "%s", resolved);
                } else {
                    if (!trk_is_nokia_serial_port(globbuf.gl_pathv[i])) continue;
                    bool duplicate = false;
                    for (int j = 0; j < port_cnt; j++) if (!strcmp(try_ports[j], globbuf.gl_pathv[i])) duplicate = true;
                    if (!duplicate) snprintf(try_ports[port_cnt++], sizeof(try_ports[0]), "%s", globbuf.gl_pathv[i]);
                }
            }
            globfree(&globbuf);
        }
    }

    /* Sort candidates by priority (vendor-specific TRK interfaces first,
       AT modem interfaces excluded/last) */
    for (int i = 0; i < port_cnt; i++) {
        for (int j = i + 1; j < port_cnt; j++) {
            if (trk_serial_port_priority(try_ports[j]) > trk_serial_port_priority(try_ports[i])) {
                char temp[128];
                memcpy(temp, try_ports[i], sizeof(temp));
                snprintf(try_ports[i], sizeof(try_ports[i]), "%s", try_ports[j]);
                snprintf(try_ports[j], sizeof(try_ports[j]), "%s", temp);
            }
        }
    }

    bool any_device_exists = false;

    for (int i = 0; i < port_cnt; i++) {
        if (!g_trk_running) break;
        if (access(try_ports[i], F_OK) != 0) {
            continue;
        }

        /* Skip known AT modem ports (priority < 0) when discovering automatically */
        if (preferred_port == NULL && trk_serial_port_priority(try_ports[i]) < 0) {
            fprintf(stderr, "[*] Skipping AT modem port candidate %s\n", try_ports[i]);
            continue;
        }

        any_device_exists = true;
        int rc = trk_probe_port(trk, try_ports[i]);
        if (rc == 0) {
            return 0;
        } else if (rc == -2) {
            return -2;
        }
    }

    if (!any_device_exists) {
        fprintf(stderr, "\n[!] No serial device candidates found.\n"
                        "[i] Ensure a Nokia phone is connected over USB.\n\n");
        return -1;
    }

    fprintf(stderr, "\n[!] App TRK handshake failed on discovered serial ports.\n"
                    "[i] Please verify on the phone:\n"
                    "    1. Open App TRK (Applications → RnD Tools → TRK)\n"
                    "    2. Ensure Connection is set to 'USB'\n"
                    "    3. Select Options → Connect (Status should display 'Connected')\n\n");
    return -1;
}

void bb5_trk_close(bb5_trk_t *trk)
{
    if (trk->transport == TRK_TRANSPORT_TTY && trk->tty_fd >= 0) {
        if (trk->connected) {
            uint8_t disc[2] = { TRK_CMD_DISCONNECT, trk->seq_id++ };
            uint8_t resp[TRK_MAX_PAYLOAD];
            if (bb5_trk_send_packet(trk, disc, sizeof(disc)) == 0) {
                trk_recv_response(trk, disc[1], resp, sizeof(resp), 300);
            }
            trk->connected = false;
        }
        close(trk->tty_fd);
        trk->tty_fd = -1;
    }
}

/* ========================================================================= */
/* 4. Raw I/O & Packet Exchange                                              */
/* ========================================================================= */

int bb5_trk_send_packet(bb5_trk_t *trk, const uint8_t *payload, size_t len)
{
    uint8_t frame[TRK_MAX_FRAME];
    size_t frame_len = bb5_trk_encode_frame_ext(payload, len, frame, sizeof(frame), trk->use_ost_framing);
    if (frame_len == 0) return -1;

    if (trk->transport == TRK_TRANSPORT_TTY) {
        /* Debug TX hex dump */
        if (trk->verbose || trk->probing) {
            uint8_t cmd = len > 0 ? payload[0] : 0;
            uint8_t tok = len > 1 ? payload[1] : 0;
            trk_hexdump("TX", payload, len, cmd, tok);
            trk_hexdump_raw("TX-WIRE", frame, frame_len);
        }

        size_t sent = 0;
        while (sent < frame_len) {
            ssize_t w = write(trk->tty_fd, frame + sent, frame_len - sent);
            if (w > 0) { sent += (size_t)w; continue; }
            if (w < 0 && errno == EINTR) continue;
            if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                fd_set wfds; FD_ZERO(&wfds); FD_SET(trk->tty_fd, &wfds);
                struct timeval tv = { .tv_sec = 1, .tv_usec = 0 };
                if (select(trk->tty_fd + 1, NULL, &wfds, NULL, &tv) > 0) continue;
            }
            return -1;
        }
        return 0;
    }

    return -1;
}

/* Extract one complete OST or raw HDLC packet from the persistent stream
   buffer. Strictly follows trkutils.cpp extractResult():
   - In OST mode (0x01 0x90): length N is followed by standard HDLC (0x7E..0x7E).
     Decodes escape bytes (0x7D 0x5E->0x7E, 0x7D 0x5D->0x7D), validates FCS,
     and returns decoded payload [cmd, tok, data...].
   - If OST payload does not start with 0x7E, copies raw payload.
   - Text trace (0x01 0x02) is extracted as TRK_LOCAL_TEXT_TRACE.
   - Raw HDLC (bare 0x7E..0x7E) is decoded via bb5_trk_decode_frame. */
static int trk_extract_buffered(bb5_trk_t *trk, uint8_t *out, size_t out_cap)
{
    for (;;) {
        if (!trk->rx_len) return 0;
        if (trk->rx_buf[0] == TRK_OST_FLAG_BYTE) {
            if (trk->rx_len < 4) return 0;
            uint16_t mux = (uint16_t)((trk->rx_buf[0] << 8) | trk->rx_buf[1]);
            size_t frame_len = ((size_t)trk->rx_buf[2] << 8) | trk->rx_buf[3];
            if (frame_len > TRK_MAX_FRAME || (mux != 0x0190 && mux != 0x0102)) {
                memmove(trk->rx_buf, trk->rx_buf + 1, --trk->rx_len);
                continue;
            }
            if (trk->rx_len < frame_len + 4) return 0;
            int result = 0;
            const uint8_t *ost_payload = trk->rx_buf + 4;
            if (mux == 0x0190) {
                if (frame_len >= 2 && ost_payload[0] == TRK_DELIMITER) {
                    /* HDLC frame encapsulated in OST per trkutils.cpp extractResult() */
                    size_t decoded = 0;
                    if (bb5_trk_decode_frame(ost_payload, frame_len, out, &decoded) && decoded <= out_cap) {
                        result = (int)decoded;
                        trk->link_establishment = false;
                        trk->use_ost_framing = true;
                    }
                } else if (frame_len <= out_cap) {
                    /* Raw non-HDLC OST payload fallback */
                    memcpy(out, ost_payload, frame_len);
                    result = (int)frame_len;
                    trk->link_establishment = false;
                    trk->use_ost_framing = true;
                }
            } else if (mux == 0x0102 && frame_len <= out_cap - 3) {
                /* Qt treats OST text trace as a TrkResult with token 0. */
                out[0] = TRK_LOCAL_TEXT_TRACE;
                out[1] = (uint8_t)((frame_len >> 8) & 0xff);
                out[2] = (uint8_t)(frame_len & 0xff);
                memcpy(out + 3, ost_payload, frame_len);
                result = (int)(frame_len + 3);
            }
            size_t consumed = frame_len + 4;
            memmove(trk->rx_buf, trk->rx_buf + consumed, trk->rx_len - consumed);
            trk->rx_len -= consumed;
            if (result > 0) return result;
            continue;
        }
        if (trk->rx_buf[0] == TRK_DELIMITER) {
            size_t end = 1;
            while (end < trk->rx_len && trk->rx_buf[end] != TRK_DELIMITER) end++;
            if (end == trk->rx_len) return 0;
            size_t frame_len = end + 1, decoded = 0;
            int result = 0;
            if (bb5_trk_decode_frame(trk->rx_buf, frame_len, out, &decoded) && decoded <= out_cap)
                result = (int)decoded;
            memmove(trk->rx_buf, trk->rx_buf + frame_len, trk->rx_len - frame_len);
            trk->rx_len -= frame_len;
            if (result > 0) return result;
            continue;
        }
        /* Skip garbage byte */
        memmove(trk->rx_buf, trk->rx_buf + 1, --trk->rx_len);
    }
}

static int64_t trk_monotonic_ms(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

int bb5_trk_recv_packet(bb5_trk_t *trk, uint8_t *out_payload, size_t max_len, int timeout_ms)
{
    if (!trk || !out_payload || !max_len || trk->transport != TRK_TRANSPORT_TTY || trk->tty_fd < 0)
        return -1;
    const int64_t deadline = trk_monotonic_ms() + timeout_ms;
    while (g_trk_running) {
        int packet_len = trk_extract_buffered(trk, out_payload, max_len);
        if (packet_len > 0) {
            /* Debug RX hex dump for decoded payload */
            if (trk->verbose || trk->probing) {
                uint8_t cmd = packet_len > 0 ? out_payload[0] : 0;
                uint8_t tok = packet_len > 1 ? out_payload[1] : 0;
                trk_hexdump("RX", out_payload, (size_t)packet_len, cmd, tok);
            }
            return packet_len;
        }
        if (trk->rx_len == sizeof(trk->rx_buf)) {
            memmove(trk->rx_buf, trk->rx_buf + 1, --trk->rx_len);
        }
        int wait_ms = timeout_ms < 0 ? 100 : (int)(deadline - trk_monotonic_ms());
        if (wait_ms <= 0) break;
        if (wait_ms > 50) wait_ms = 50;
        fd_set fds; FD_ZERO(&fds); FD_SET(trk->tty_fd, &fds);
        struct timeval tv = { .tv_sec = wait_ms / 1000, .tv_usec = (wait_ms % 1000) * 1000 };
        int sel = select(trk->tty_fd + 1, &fds, NULL, NULL, &tv);
        if (sel < 0) { if (errno == EINTR) continue; return -2; }
        if (sel == 0) continue;
        ssize_t n = read(trk->tty_fd, trk->rx_buf + trk->rx_len,
                         sizeof(trk->rx_buf) - trk->rx_len);
        if (n > 0) {
            if (trk->probing) {
                trk_hexdump_raw("RX-WIRE", trk->rx_buf + trk->rx_len, (size_t)n);
            }
            trk->rx_len += (size_t)n;
        } else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
            return -2; /* transport closed or failed */
        }
    }
    return -1;
}

/* Consume asynchronous notifications and stale replies until any parsed
   result for this token arrives, as Qt Creator's token queue does. */
static int trk_recv_response(bb5_trk_t *trk, uint8_t token, uint8_t *resp,
                             size_t resp_cap, int timeout_ms)
{
    int remaining = timeout_ms;
    while ((remaining > 0 || timeout_ms < 0) && g_trk_running) {
        int wait_ms = timeout_ms < 0 ? 100 : (remaining > 100 ? 100 : remaining);
        int len = bb5_trk_recv_packet(trk, resp, resp_cap, wait_ms);
        if (len == -2) return -2;
        if (timeout_ms >= 0) remaining -= wait_ms;
        if (len < 2) continue;
        /* Match Qt's queue: any parsed response carrying this token releases
           the pending write; debug output can release the initial Ping too. */
        bool token_match = len >= 2 && resp[1] == token;
        bool implicit_zero_token = len >= 1 &&
            (resp[0] == TRK_LOCAL_TEXT_TRACE || resp[0] == TRK_LOCAL_DEBUG_OUTPUT) && token == 0;
        if (resp[0] == TRK_LOCAL_TEXT_TRACE) {
            uint16_t trace_len = len >= 3 ? (uint16_t)((resp[1] << 8) | resp[2]) : 0;
            if (trace_len + 3 <= (uint16_t)len && trace_len > 8) {
                size_t text_len = trace_len - 8;
                printf("[RDebug] %.*s", (int)text_len, (const char *)&resp[11]);
                if (text_len && resp[10 + text_len] != '\n') putchar('\n');
                fflush(stdout);
            }
        } else if (resp[0] == TRK_LOCAL_DEBUG_OUTPUT) {
            if (len >= 3) {
                uint16_t mux = (uint16_t)((resp[1] << 8) | resp[2]);
                printf("[OST 0x%04X] %.*s", mux, len - 3, (const char *)&resp[3]);
                if (len > 3 && resp[len - 1] != '\n') putchar('\n');
                fflush(stdout);
            }
        } else if (resp[0] == TRK_CMD_WRITE_FILE || resp[0] == 0xD1) {
            if (len >= 7) {
                uint16_t str_len = (uint16_t)((resp[5] << 8) | resp[6]);
                if (len >= 7 + str_len) {
                    printf("[RDebug] %.*s", str_len, (const char *)&resp[7]);
                    if (str_len > 0 && resp[7 + str_len - 1] != '\n') printf("\n");
                    fflush(stdout);
                }
            } else if (len >= 3) {
                printf("[RDebug] %.*s\n", len - 3, (const char *)&resp[2]);
                fflush(stdout);
            }
            uint8_t ack_payload[3] = { TRK_CMD_REPLY_ACK, resp[1], TRK_ERR_NONE };
            bb5_trk_send_packet(trk, ack_payload, sizeof(ack_payload));
        } else if (resp[0] == TRK_CMD_NOTIFY_STOPPED || resp[0] == TRK_CMD_NOTIFY_EXCEPTION ||
            resp[0] == TRK_CMD_NOTIFY_INTERNAL_ERROR) {
            uint8_t ack[] = { TRK_CMD_REPLY_ACK, resp[1], TRK_ERR_NONE };
            (void)bb5_trk_send_packet(trk, ack, sizeof(ack));
        }
        if (implicit_zero_token || token_match)
            return len;
    }
    return -1;
}

/* ========================================================================= */
/* 5. High-Level Commands                                                    */
/* ========================================================================= */

int bb5_trk_connect(bb5_trk_t *trk)
{
    if (trk->connected) {
        return 0;
    }

    fprintf(stderr, "[*] Performing MetroTRK Handshake (Qt Creator Launcher Sequence)...\n");

    uint8_t resp[TRK_MAX_PAYLOAD];

    /* Qt Creator sequence (launcher.cpp lines 280-285):
       Disconnect -> SupportMask -> CpuType -> Versions -> Connect */
    const uint8_t commands[] = {
        TRK_CMD_DISCONNECT,
        TRK_CMD_SUPPORT_MASK,
        TRK_CMD_CPU_TYPE,
        TRK_CMD_VERSIONS,
        TRK_CMD_CONNECT
    };

    uint8_t major = 0, minor = 0, protocol_major = 0, protocol_minor = 0;

    for (size_t c = 0; c < sizeof(commands); c++) {
        uint8_t token = trk->seq_id++;
        uint8_t request[2] = { commands[c], token };
        if (bb5_trk_send_packet(trk, request, sizeof(request)) < 0) return -1;
        int len = trk_recv_response(trk, token, resp, sizeof(resp), 8000);
        if (len < 2 || resp[1] != token) {
            fprintf(stderr, "[!] TRK command 0x%02X (%s) failed or timed out\n",
                    request[0], trk_cmd_name(request[0]));
            if (commands[c] == TRK_CMD_DISCONNECT) {
                /* Disconnect is best-effort: a stale/missing session may not
                   ACK it. Continue the handshake rather than aborting. */
                continue;
            }
            return -1;
        }
        uint8_t error = trk_result_error_code(resp, len);
        if (error != TRK_ERR_NONE && commands[c] != TRK_CMD_DISCONNECT) {
            fprintf(stderr, "[!] TRK command 0x%02X (%s) returned error 0x%02X (%s)\n",
                    request[0], trk_cmd_name(request[0]), error, trk_error_name(error));
        }
        if (commands[c] == TRK_CMD_SUPPORT_MASK && error == TRK_ERR_NONE)
            trk->supported = true;
        if (commands[c] == TRK_CMD_CPU_TYPE && error == TRK_ERR_NONE && len >= 9)
            fprintf(stderr, "[+] TRK CPU type: %u.%u, endian=%s\n", resp[3], resp[4], resp[5] ? "big" : "little");
        if (commands[c] == TRK_CMD_VERSIONS && error == TRK_ERR_NONE && len >= 7) {
            major = resp[3]; minor = resp[4]; protocol_major = resp[5]; protocol_minor = resp[6];
        }
        if (commands[c] == TRK_CMD_CONNECT && error == TRK_ERR_NONE) {
            if (len > 3) {
                size_t str_len = (size_t)(len - 3);
                if (str_len >= sizeof(trk->version_str)) str_len = sizeof(trk->version_str) - 1;
                memcpy(trk->version_str, &resp[3], str_len);
                trk->version_str[str_len] = '\0';
            } else if (major || protocol_major) {
                snprintf(trk->version_str, sizeof(trk->version_str),
                         "MetroTRK v%u.%u (Protocol %u.%u)", major, minor, protocol_major, protocol_minor);
            } else {
                snprintf(trk->version_str, sizeof(trk->version_str), "MetroTRK 3.5 (Symbian OS)");
            }
        }
    }
    trk->connected = true;
    trk->verbose = 0; /* reduce noise after successful handshake */
    fprintf(stderr, "[+] Handshake established! Remote Kernel: %s\n", trk->version_str);
    printf("[+] Connected to %s\n", trk->version_str);
    return 0;
}

static int trk_close_file(bb5_trk_t *trk, uint32_t handle)
{
    time_t now = time(NULL);
    struct tm utc;
    if (!gmtime_r(&now, &utc)) {
        fprintf(stderr, "[!] Could not get UTC time for TRK CloseFile\n");
        return -1;
    }

    uint8_t close_pkt[32];
    size_t cidx = 0;
    close_pkt[cidx++] = TRK_CMD_CLOSE_FILE; /* 0x4B */
    uint8_t close_token = trk->seq_id++;
    close_pkt[cidx++] = close_token;
    close_pkt[cidx++] = (uint8_t)((handle >> 24) & 0xFF);
    close_pkt[cidx++] = (uint8_t)((handle >> 16) & 0xFF);
    close_pkt[cidx++] = (uint8_t)((handle >> 8) & 0xFF);
    close_pkt[cidx++] = (uint8_t)(handle & 0xFF);
    /* Qt's appendDateTime uses one big-endian FAT date/time DWORD. */
    uint32_t fat_datetime = ((uint32_t)(utc.tm_hour << 11 | utc.tm_min << 5 | utc.tm_sec / 2) << 16) |
                            (uint32_t)((utc.tm_year + 1900 - 1980) << 9 |
                                       (utc.tm_mon + 1) << 5 | utc.tm_mday);
    close_pkt[cidx++] = (uint8_t)(fat_datetime >> 24);
    close_pkt[cidx++] = (uint8_t)(fat_datetime >> 16);
    close_pkt[cidx++] = (uint8_t)(fat_datetime >> 8);
    close_pkt[cidx++] = (uint8_t)fat_datetime;

    uint8_t resp[TRK_MAX_PAYLOAD];
    if (bb5_trk_send_packet(trk, close_pkt, cidx) < 0 ||
        trk_recv_response(trk, close_token, resp, sizeof(resp), 3000) < 3 ||
        resp[0] != TRK_CMD_REPLY_ACK || resp[2] != TRK_ERR_NONE) {
        return -1;
    }
    return 0;
}

/*
 * Uploads a local file to remote Symbian filesystem via TRK File I/O
 * (TrkOpenFile 0x4A, TrkWriteFile 0x48, TrkCloseFile 0x4B).
 */
int bb5_trk_upload_file(bb5_trk_t *trk, const char *local_path, const char *remote_path)
{
    FILE *fp = fopen(local_path, "rb");
    if (!fp) {
        fprintf(stderr, "[!] Cannot open local file '%s': %s\n", local_path, strerror(errno));
        return -1;
    }

    fseek(fp, 0, SEEK_END);
    long file_size = ftell(fp);
    fseek(fp, 0, SEEK_SET);

    /* Mute packet hex dumps during file upload */
    int saved_verbose = trk->verbose;
    bool saved_probing = trk->probing;
    trk->verbose = (getenv("BB5_TRK_VERBOSE") != NULL) ? 1 : 0;
    trk->probing = false;

    printf("[*] Uploading '%s' (%ld bytes) -> '%s' via TRK...\n", local_path, file_size, remote_path);

    /* 1. Open remote file for writing (Mode 0x0A = kDSFileOpenWrite | kDSFileOpenBinary) */
    size_t remote_len = strlen(remote_path);
    uint8_t open_pkt[512];
    size_t oidx = 0;
    open_pkt[oidx++] = TRK_CMD_OPEN_FILE;  /* 0x4A */
    uint8_t open_token = trk->seq_id++;
    open_pkt[oidx++] = open_token;
    open_pkt[oidx++] = 0x0A;               /* Mode: Write | Binary */
    open_pkt[oidx++] = (uint8_t)((remote_len >> 8) & 0xFF);
    open_pkt[oidx++] = (uint8_t)(remote_len & 0xFF);
    memcpy(&open_pkt[oidx], remote_path, remote_len);
    oidx += remote_len;

    if (bb5_trk_send_packet(trk, open_pkt, oidx) < 0) {
        fprintf(stderr, "[!] Failed to send TrkOpenFile\n");
        fclose(fp);
        return -1;
    }

    uint8_t resp[TRK_MAX_PAYLOAD];
    int len = trk_recv_response(trk, open_token, resp, sizeof(resp), 3000);
    if (len < 8 || resp[0] != TRK_CMD_REPLY_ACK || resp[2] != TRK_ERR_NONE) {
        trk_report_reply("TrkOpenFile", resp, len);
        fclose(fp);
        return -1;
    }

    /* Extract 32-bit remote file handle: in ACK (0x80 <tok> <err> <pad> <h0> <h1> <h2> <h3>) */
    uint32_t handle = (uint32_t)(((uint32_t)resp[4] << 24) |
                                 ((uint32_t)resp[5] << 16) |
                                 ((uint32_t)resp[6] << 8)  |
                                 (uint32_t)resp[7]);

    /* Diagnostic: log the raw open ACK so the handle offset can be verified
       against the TRK variant if a later WriteFile is rejected. */
    fprintf(stderr, "[*] TrkOpenFile ACK handle=0x%08X raw:", handle);
    for (int i = 0; i < (len < 16 ? len : 16); i++)
        fprintf(stderr, " %02X", resp[i]);
    fputc('\n', stderr);

    /* 2. Write file in 1024-byte chunks (fits comfortably within TRK OST MTU) */
    uint8_t chunk[1024];
    long uploaded = 0;

    while (uploaded < file_size) {
        size_t to_read = (size_t)(file_size - uploaded);
        if (to_read > sizeof(chunk)) to_read = sizeof(chunk);

        size_t r = fread(chunk, 1, to_read, fp);
        if (r != to_read) {
            fprintf(stderr, "\n[!] Local file read failed during TRK upload\n");
            trk_close_file(trk, handle);
            fclose(fp);
            return -1;
        }

        uint8_t wr_pkt[TRK_MAX_PAYLOAD];
        size_t widx = 0;
        wr_pkt[widx++] = TRK_CMD_WRITE_FILE_CHUNK; /* 0x48 */
        uint8_t write_token = trk->seq_id++;
        wr_pkt[widx++] = write_token;
        wr_pkt[widx++] = (uint8_t)((handle >> 24) & 0xFF);
        wr_pkt[widx++] = (uint8_t)((handle >> 16) & 0xFF);
        wr_pkt[widx++] = (uint8_t)((handle >> 8) & 0xFF);
        wr_pkt[widx++] = (uint8_t)(handle & 0xFF);
        wr_pkt[widx++] = (uint8_t)((r >> 8) & 0xFF);
        wr_pkt[widx++] = (uint8_t)(r & 0xFF);
        memcpy(&wr_pkt[widx], chunk, r);
        widx += r;

        if (bb5_trk_send_packet(trk, wr_pkt, widx) < 0) {
            fprintf(stderr, "\n[!] TrkWriteFile failed to send\n");
            trk_close_file(trk, handle);
            fclose(fp);
            return -1;
        }

        len = trk_recv_response(trk, write_token, resp, sizeof(resp), 15000);
        if (len < 3 || resp[0] != TRK_CMD_REPLY_ACK || resp[2] != TRK_ERR_NONE) {
            trk_report_reply("TrkWriteFile", resp, len);
            trk_close_file(trk, handle);
            fclose(fp);
            return -1;
        }

        uploaded += r;
        int pct = file_size > 0 ? (int)((uploaded * 100) / file_size) : 100;
        printf("\r[*] Upload progress: %3d%%", pct);
        fflush(stdout);
    }
    printf("\n");
    fclose(fp);

    /* 3. Close remote file */
    if (trk_close_file(trk, handle) < 0) {
        fprintf(stderr, "[!] TRK CloseFile failed\n");
        trk->verbose = saved_verbose;
        trk->probing = saved_probing;
        return -1;
    }

    trk->verbose = saved_verbose;
    trk->probing = saved_probing;
    printf("[+] Remote file upload complete!\n");
    return 0;
}

/*
 * Downloads a remote file from the Symbian filesystem via TRK File I/O
 * (TrkOpenFile 0x4A, TrkReadFile 0x49, TrkCloseFile 0x4B).
 * If local_path is "-", output is written directly to stdout.
 */
int bb5_trk_download_file(bb5_trk_t *trk, const char *remote_path, const char *local_path)
{
    if (!trk || !remote_path || !local_path) return -1;

    size_t remote_len = strlen(remote_path);
    uint8_t open_pkt[512];
    size_t oidx = 0;
    open_pkt[oidx++] = TRK_CMD_OPEN_FILE;  /* 0x4A */
    uint8_t open_token = trk->seq_id++;
    open_pkt[oidx++] = open_token;
    open_pkt[oidx++] = 0x09;               /* Mode: Read | Binary */
    open_pkt[oidx++] = (uint8_t)((remote_len >> 8) & 0xFF);
    open_pkt[oidx++] = (uint8_t)(remote_len & 0xFF);
    memcpy(&open_pkt[oidx], remote_path, remote_len);
    oidx += remote_len;

    if (bb5_trk_send_packet(trk, open_pkt, oidx) < 0) {
        fprintf(stderr, "[!] Failed to send TrkOpenFile\n");
        return -1;
    }

    uint8_t resp[TRK_MAX_PAYLOAD];
    int len = trk_recv_response(trk, open_token, resp, sizeof(resp), 3000);
    if (len < 8 || resp[0] != TRK_CMD_REPLY_ACK || resp[2] != TRK_ERR_NONE) {
        fprintf(stderr, "[!] TrkOpenFile failed for '%s' (error 0x%02X)\n", remote_path, (len >= 3) ? resp[2] : 0xFF);
        return -1;
    }

    uint32_t handle = (uint32_t)(((uint32_t)resp[4] << 24) |
                                 ((uint32_t)resp[5] << 16) |
                                 ((uint32_t)resp[6] << 8)  |
                                 (uint32_t)resp[7]);

    bool to_stdout = (strcmp(local_path, "-") == 0);
    FILE *fp = to_stdout ? stdout : fopen(local_path, "wb");
    if (!fp) {
        fprintf(stderr, "[!] Cannot open local destination file '%s': %s\n", local_path, strerror(errno));
        trk_close_file(trk, handle);
        return -1;
    }

    long total_read = 0;
    while (1) {
        uint8_t rd_pkt[16];
        size_t ridx = 0;
        rd_pkt[ridx++] = TRK_CMD_READ_FILE_CHUNK; /* 0x49 */
        uint8_t rd_token = trk->seq_id++;
        rd_pkt[ridx++] = rd_token;
        rd_pkt[ridx++] = (uint8_t)((handle >> 24) & 0xFF);
        rd_pkt[ridx++] = (uint8_t)((handle >> 16) & 0xFF);
        rd_pkt[ridx++] = (uint8_t)((handle >> 8) & 0xFF);
        rd_pkt[ridx++] = (uint8_t)(handle & 0xFF);
        uint16_t req_len = 1024;
        rd_pkt[ridx++] = (uint8_t)((req_len >> 8) & 0xFF);
        rd_pkt[ridx++] = (uint8_t)(req_len & 0xFF);

        if (bb5_trk_send_packet(trk, rd_pkt, ridx) < 0) {
            fprintf(stderr, "[!] TrkReadFile failed during send\n");
            break;
        }

        len = trk_recv_response(trk, rd_token, resp, sizeof(resp), 3000);
        if (len < 6 || resp[0] != TRK_CMD_REPLY_ACK || resp[2] != TRK_ERR_NONE) {
            /* EOF or read error */
            if (total_read == 0) {
                fprintf(stderr, "[*] TrkReadFile first reply len=%d raw:", len);
                for (int i = 0; i < (len < 32 ? len : 32); i++) fprintf(stderr, " %02X", resp[i]);
                fputc('\n', stderr);
            }
            break;
        }

        /* ReadFileChunk ACK layout: [0x80][token][err][pad][len:2 BE][data...] */
        uint16_t bytes_read = (uint16_t)(((uint16_t)resp[4] << 8) | resp[5]);
        if (bytes_read == 0) {
            break; /* Clean EOF */
        }

        size_t payload_bytes = (len > 6) ? (size_t)(len - 6) : 0;
        if (payload_bytes > bytes_read) payload_bytes = bytes_read;
        if (payload_bytes > 0) {
            fwrite(&resp[6], 1, payload_bytes, fp);
            total_read += payload_bytes;
        }
        if (payload_bytes < req_len) {
            break; /* Short read = EOF */
        }
    }

    if (!to_stdout) {
        fclose(fp);
        printf("[+] Downloaded %ld bytes from '%s' -> '%s'\n", total_read, remote_path, local_path);
    } else {
        fflush(stdout);
    }

    if (trk_close_file(trk, handle) < 0) {
        /* Some AppTRK versions reject non-zero FAT timestamps on read-only handles */
        uint8_t zclose[10] = {
            TRK_CMD_CLOSE_FILE, trk->seq_id++,
            (uint8_t)((handle >> 24) & 0xFF), (uint8_t)((handle >> 16) & 0xFF),
            (uint8_t)((handle >> 8) & 0xFF),  (uint8_t)(handle & 0xFF),
            0, 0, 0, 0
        };
        uint8_t cresp[TRK_MAX_PAYLOAD];
        if (bb5_trk_send_packet(trk, zclose, sizeof(zclose)) >= 0) {
            (void)trk_recv_response(trk, zclose[1], cresp, sizeof(cresp), 2000);
        }
    }
    return 0;
}

/*
 * Reads memory from the target device via TRK (kDSReadMemory 0x10).
 * Request format: [0x10, token, options(1), length(2), addr(4), pid(4), tid(4)] (17 bytes total)
 * Returns number of bytes read, or -1 on error.
 */
int bb5_trk_read_memory(bb5_trk_t *trk, uint32_t addr, uint16_t length, uint8_t *out_data)
{
    if (!trk || !out_data || length == 0) return -1;
    if (length > 2048) length = 2048;

    uint8_t pkt[32];
    size_t idx = 0;
    pkt[idx++] = TRK_CMD_READ_MEMORY; /* 0x10 */
    uint8_t token = trk->seq_id++;
    pkt[idx++] = token;
    pkt[idx++] = 0x08; /* Options: 0x08 (DS_MSG_MEMORY_USERVIEW) */
    pkt[idx++] = (uint8_t)((length >> 8) & 0xFF);
    pkt[idx++] = (uint8_t)(length & 0xFF);
    pkt[idx++] = (uint8_t)((addr >> 24) & 0xFF);
    pkt[idx++] = (uint8_t)((addr >> 16) & 0xFF);
    pkt[idx++] = (uint8_t)((addr >> 8) & 0xFF);
    pkt[idx++] = (uint8_t)(addr & 0xFF);
    pkt[idx++] = (uint8_t)((trk->active_pid >> 24) & 0xFF);
    pkt[idx++] = (uint8_t)((trk->active_pid >> 16) & 0xFF);
    pkt[idx++] = (uint8_t)((trk->active_pid >> 8) & 0xFF);
    pkt[idx++] = (uint8_t)(trk->active_pid & 0xFF);
    pkt[idx++] = (uint8_t)((trk->active_tid >> 24) & 0xFF);
    pkt[idx++] = (uint8_t)((trk->active_tid >> 16) & 0xFF);
    pkt[idx++] = (uint8_t)((trk->active_tid >> 8) & 0xFF);
    pkt[idx++] = (uint8_t)(trk->active_tid & 0xFF);

    if (bb5_trk_send_packet(trk, pkt, idx) < 0) return -1;

    uint8_t resp[TRK_MAX_PAYLOAD];
    int len = trk_recv_response(trk, token, resp, sizeof(resp), 3000);
    if (len < 5 || resp[0] != TRK_CMD_REPLY_ACK || resp[2] != TRK_ERR_NONE) {
        if (len >= 3) {
            fprintf(stderr, "[!] TRK ReadMemory failed: error 0x%02X (%s)\n",
                    resp[2], trk_error_name(resp[2]));
        }
        return -1;
    }

    uint16_t resp_len = (uint16_t)((resp[3] << 8) | resp[4]);
    if (resp_len > length) resp_len = length;
    if ((int)(5 + resp_len) > len) resp_len = (uint16_t)(len > 5 ? (len - 5) : 0);
    memcpy(out_data, &resp[5], resp_len);
    return (int)resp_len;
}

/*
 * Writes memory on the target device via TRK (kDSWriteMemory 0x11).
 * Request format: [0x11, token, options(1), length(2), addr(4), pid(4), tid(4), data...]
 * Returns 0 on success, or -1 on error.
 */
int bb5_trk_write_memory(bb5_trk_t *trk, uint32_t addr, uint16_t length, const uint8_t *in_data)
{
    if (!trk || !in_data || length == 0) return -1;
    if (length > 2048) length = 2048;

    uint8_t pkt[TRK_MAX_PAYLOAD];
    size_t idx = 0;
    pkt[idx++] = TRK_CMD_WRITE_MEMORY; /* 0x11 */
    uint8_t token = trk->seq_id++;
    pkt[idx++] = token;
    pkt[idx++] = 0x08; /* Options: 0x08 (DS_MSG_MEMORY_USERVIEW) */
    pkt[idx++] = (uint8_t)((length >> 8) & 0xFF);
    pkt[idx++] = (uint8_t)(length & 0xFF);
    pkt[idx++] = (uint8_t)((addr >> 24) & 0xFF);
    pkt[idx++] = (uint8_t)((addr >> 16) & 0xFF);
    pkt[idx++] = (uint8_t)((addr >> 8) & 0xFF);
    pkt[idx++] = (uint8_t)(addr & 0xFF);
    pkt[idx++] = (uint8_t)((trk->active_pid >> 24) & 0xFF);
    pkt[idx++] = (uint8_t)((trk->active_pid >> 16) & 0xFF);
    pkt[idx++] = (uint8_t)((trk->active_pid >> 8) & 0xFF);
    pkt[idx++] = (uint8_t)(trk->active_pid & 0xFF);
    pkt[idx++] = (uint8_t)((trk->active_tid >> 24) & 0xFF);
    pkt[idx++] = (uint8_t)((trk->active_tid >> 16) & 0xFF);
    pkt[idx++] = (uint8_t)((trk->active_tid >> 8) & 0xFF);
    pkt[idx++] = (uint8_t)(trk->active_tid & 0xFF);
    memcpy(&pkt[idx], in_data, length);
    idx += length;

    if (bb5_trk_send_packet(trk, pkt, idx) < 0) return -1;

    uint8_t resp[TRK_MAX_PAYLOAD];
    int len = trk_recv_response(trk, token, resp, sizeof(resp), 3000);
    if (len < 3 || resp[0] != TRK_CMD_REPLY_ACK || resp[2] != TRK_ERR_NONE) {
        if (len >= 3) {
            fprintf(stderr, "[!] TRK WriteMemory failed: error 0x%02X (%s)\n",
                    resp[2], trk_error_name(resp[2]));
        }
        return -1;
    }
    return 0;
}

/*
 * Check a target file through MetroTRK File I/O. Returns 1 when readable,
 * 0 when the target reports it absent/unopenable, and -1 for protocol errors.
 */
int bb5_trk_remote_file_exists(bb5_trk_t *trk, const char *remote_path)
{
    if (!trk || !remote_path || !remote_path[0]) return -1;

    size_t path_len = strlen(remote_path);
    if (path_len > 500) {
        fprintf(stderr, "[!] Remote path is too long for TRK OpenFile.\n");
        return -1;
    }

    uint8_t request[512];
    size_t idx = 0;
    request[idx++] = TRK_CMD_OPEN_FILE;
    uint8_t open_token = trk->seq_id++;
    request[idx++] = open_token;
    request[idx++] = 0x09; /* Read | Binary */
    request[idx++] = (uint8_t)(path_len >> 8);
    request[idx++] = (uint8_t)path_len;
    memcpy(&request[idx], remote_path, path_len);
    idx += path_len;

    if (bb5_trk_send_packet(trk, request, idx) < 0) return -1;

    uint8_t response[TRK_MAX_PAYLOAD];
    int len = trk_recv_response(trk, open_token, response, sizeof(response), 3000);
    if (len < 3) {
        fprintf(stderr, "[!] TRK OpenFile response missing for '%s'.\n", remote_path);
        return -1;
    }
    if (response[0] == TRK_CMD_REPLY_NAK) return 0;
    if (response[0] != TRK_CMD_REPLY_ACK) {
        fprintf(stderr, "[!] Invalid TRK OpenFile response 0x%02X for '%s'.\n",
                response[0], remote_path);
        return -1;
    }
    if (response[2] != TRK_ERR_NONE) return 0;
    if (len < 8) {
        fprintf(stderr, "[!] TRK OpenFile ACK omitted the file handle for '%s'.\n", remote_path);
        return -1;
    }

    uint32_t handle = ((uint32_t)response[4] << 24) | ((uint32_t)response[5] << 16) |
                      ((uint32_t)response[6] << 8)  | (uint32_t)response[7];
    if (trk_close_file(trk, handle) < 0) {
        fprintf(stderr, "[!] TRK CloseFile failed after opening '%s'.\n", remote_path);
        return 1; /* The open succeeded, so the requested file exists. */
    }
    return 1;
}

/* Large SISX packages may keep SWInstall busy for minutes after upload.
 * Notifications can consume a receive slice early, so use elapsed wall time. */
#define SWINSTALL_TIMEOUT_MS 180000

static int trk_wait_install(bb5_trk_t *trk, uint8_t token, uint8_t *resp,
                            size_t cap, int timeout_ms)
{
    const int64_t start = trk_monotonic_ms();
    int next_update = 15000;
    printf("[*] Awaiting Symbian SWInstall completion (up to %d s)...\n", timeout_ms / 1000);
    fflush(stdout);
    while (g_trk_running) {
        int elapsed = (int)(trk_monotonic_ms() - start);
        int left = timeout_ms - elapsed;
        if (left <= 0) {
            fprintf(stderr, "[!] No SWInstall reply after %d s. Installation may still be running.\n",
                    timeout_ms / 1000);
            return -1;
        }
        if (elapsed >= next_update) {
            printf("[*] Still waiting for SWInstall (%d/%d s)...\n", elapsed / 1000, timeout_ms / 1000);
            fflush(stdout);
            next_update += 15000;
        }
        int len = trk_recv_response(trk, token, resp, cap, left < 1000 ? left : 1000);
        if (len == -2) {
            fprintf(stderr, "[!] TRK connection lost while waiting for SWInstall.\n");
            return -1;
        }
        if (len < 2 || resp[1] != token) continue;
        if (resp[0] == TRK_CMD_REPLY_NAK) {
            fprintf(stderr, "[!] TRK rejected the installation request (NAK).\n");
            return -1;
        }
        if (resp[0] != TRK_CMD_REPLY_ACK) continue;
        if (len < 3) {
            fprintf(stderr, "[!] Incomplete SWInstall reply.\n");
            return -1;
        }
        return len;
    }
    return -1;
}

/*
 * Installs a SIS/SISX package silently on phone via TRK
 * (Stages local packages on the selected drive before TrkInstallFile 0x4D).
 */
int bb5_trk_install_sis(bb5_trk_t *trk, const char *sis_path, char target_drive)
{
    char remote_path_buf[512];
    const char *remote_temp = NULL;

    char drv = (target_drive == 'e' || target_drive == 'E') ? 'E' : 'C';

    /* If the path looks like a Symbian drive path (e.g. E:/path or C:\path), use directly */
    if (sis_path && sis_path[0] && sis_path[1] == ':') {
        strncpy(remote_path_buf, sis_path, sizeof(remote_path_buf) - 1);
        remote_path_buf[sizeof(remote_path_buf) - 1] = '\0';
        for (char *p = remote_path_buf; *p; p++) {
            if (*p == '/') *p = '\\';
        }
        remote_temp = remote_path_buf;
        printf("[*] Using existing remote package on phone: '%s'\n", remote_temp);
    } else {
        /* Local file path: upload to temporary remote location first */
        char resolved[512];
        strncpy(resolved, sis_path, sizeof(resolved) - 1);
        resolved[sizeof(resolved) - 1] = '\0';

        if (access(resolved, F_OK) != 0) {
            fprintf(stderr, "[!] Package file not found: %s\n", sis_path);
            return -1;
        }

        remote_temp = drv == 'E' ? "E:\\testtemp.sis" : "C:\\data\\testtemp.sis";
        if (bb5_trk_upload_file(trk, resolved, remote_temp) < 0) {
            fprintf(stderr, "[!] Failed to upload package to '%s'. Installation cancelled.\n",
                    remote_temp);
            return -1;
        }
    }

    printf("[*] Triggering silent background installation to drive %c: via TRK (kDSInstallFile 0x4D)...\n", drv);

    trk->verbose = (getenv("BB5_TRK_VERBOSE") != NULL) ? 1 : 0;
    trk->probing = false;

    /* TrkInstallFile 0x4D wire format: Drive byte 'C'/'E', uint16 length, path */
    size_t rlen = strlen(remote_temp);
    uint8_t pkt[256];
    size_t idx = 0;
    pkt[idx++] = TRK_CMD_INSTALL_SILENT; /* 0x4D */
    pkt[idx++] = trk->seq_id++;
    pkt[idx++] = drv; /* Target Drive letter */
    pkt[idx++] = (uint8_t)((rlen >> 8) & 0xFF);
    pkt[idx++] = (uint8_t)(rlen & 0xFF);
    memcpy(&pkt[idx], remote_temp, rlen);
    idx += rlen;

    if (bb5_trk_send_packet(trk, pkt, idx) < 0) {
        fprintf(stderr, "[!] Failed to send InstallFile request\n");
        return -1;
    }
    uint8_t install_token = pkt[1];

    uint8_t resp[TRK_MAX_PAYLOAD];
    int len = trk_wait_install(trk, install_token, resp, sizeof(resp), SWINSTALL_TIMEOUT_MS);
    if (len < 0) return -1;

    if (resp[2] != TRK_ERR_NONE) {
        fprintf(stderr, "[!] Installation error from Symbian SWInstall: 0x%02X (%s)",
                resp[2], trk_error_name(resp[2]));
        if (len >= 7) {
            int32_t os_err = (int32_t)((resp[3] << 24) | (resp[4] << 16) | (resp[5] << 8) | resp[6]);
            fprintf(stderr, " [OS error: %d / 0x%08X]", os_err, (uint32_t)os_err);
        } else if (len > 3) {
            fprintf(stderr, " (data:");
            for (int i = 3; i < len; i++) fprintf(stderr, " %02X", resp[i]);
            fprintf(stderr, ")");
        }
        fputc('\n', stderr);
        if (resp[2] == 0xF9) {
            fprintf(stderr, "    (Certificate / Security Error: package signature rejected)\n");
        } else if (resp[2] == 0xF8) {
            fprintf(stderr, "    (Capabilities Error: package requests disallowed capabilities)\n");
        } else if (resp[2] == 0x20) {
            fprintf(stderr, "    (Possible causes: target drive %c: not ready / no MicroSD, SISX format error, or certificate mismatch with an already-installed package)\n", drv);
        }
        return -1;
    }

    printf("[+] Package '%s' successfully installed on Nokia phone!\n", sis_path);
    return 0;
}

static int trk_create_process_cmd(bb5_trk_t *trk, const char *path, const char *arguments, uint8_t *resp, size_t resp_max)
{
    char norm_path[512];
    strncpy(norm_path, path, sizeof(norm_path) - 1);
    norm_path[sizeof(norm_path) - 1] = '\0';
    for (char *p = norm_path; *p; p++) {
        if (*p == '/') *p = '\\';
    }

    size_t path_len = strlen(norm_path);
    size_t args_len = arguments ? strlen(arguments) : 0;
    size_t cmdline_len = path_len + args_len + 2; /* path\0args\0 */
    if (cmdline_len > UINT16_MAX || cmdline_len + 7 > 512) {
        fprintf(stderr, "[!] TRK executable path and arguments are too long.\n");
        return -1;
    }

    uint8_t payload[512];
    size_t idx = 0;
    payload[idx++] = TRK_CMD_CREATE_PROCESS; /* 0x40 */
    uint8_t create_token = trk->seq_id++;
    payload[idx++] = create_token;
    payload[idx++] = 0x00;                   /* Item type MSB: 0x00 */
    payload[idx++] = 0x00;                   /* Item type LSB: 0x00 (Process) */
    payload[idx++] = 0x00;                   /* Options: 0x00 */
    payload[idx++] = (uint8_t)((cmdline_len >> 8) & 0xFF);
    payload[idx++] = (uint8_t)(cmdline_len & 0xFF);
    memcpy(&payload[idx], norm_path, path_len);
    idx += path_len;
    payload[idx++] = '\0';                   /* Binary delimiter */
    if (args_len) {
        memcpy(&payload[idx], arguments, args_len);
        idx += args_len;
    }
    payload[idx++] = '\0';                   /* Arguments delimiter */

    if (bb5_trk_send_packet(trk, payload, idx) < 0) {
        fprintf(stderr, "[!] Failed to send CreateProcess packet.\n");
        return -1;
    }

    return trk_recv_response(trk, create_token, resp, resp_max, 3000);
}

/*
 * Create a process on Symbian OS via TRK (kDSCreateProcess 0x40) and store
 * the returned PID/TID. The new process is left STOPPED at its entry point.
 */
static int trk_create_process(bb5_trk_t *trk, const char *exe_path, const char *arguments)
{
    if (!exe_path || exe_path[0] == '\0') {
        fprintf(stderr, "[!] No executable path supplied for TRK CreateProcess.\n");
        return -1;
    }

    if (!arguments) arguments = "";

    printf("[*] Creating '%s'%s%s via TRK supervisor (stopped)...\n", exe_path,
           arguments[0] ? " " : "", arguments[0] ? arguments : "");

    uint8_t resp[TRK_MAX_PAYLOAD];
    int len = trk_create_process_cmd(trk, exe_path, arguments, resp, sizeof(resp));

    /* If the initial attempt with the full path failed, retry with bare name. */
    if (len >= 3 && resp[0] == TRK_CMD_REPLY_ACK && resp[2] != TRK_ERR_NONE) {
        const char *base = strrchr(exe_path, '\\');
        if (!base) base = strrchr(exe_path, '/');
        if (base && *(base + 1)) {
            printf("[*] Path '%s' returned 0x%02X; trying bare name '%s'...\n",
                   exe_path, resp[2], base + 1);
            len = trk_create_process_cmd(trk, base + 1, arguments, resp, sizeof(resp));
        }
    }
    if (len < 3 || resp[0] != TRK_CMD_REPLY_ACK || resp[2] != TRK_ERR_NONE) {
        fprintf(stderr, "[!] CreateProcess failed: error 0x%02X\n",
                len >= 3 ? resp[2] : 0xFF);
        return -1;
    }

    if (len >= 19) {
        trk->active_pid = (uint32_t)((resp[3] << 24) | (resp[4] << 16) | (resp[5] << 8) | resp[6]);
        trk->active_tid = (uint32_t)((resp[7] << 24) | (resp[8] << 16) | (resp[9] << 8) | resp[10]);
        trk->active_codeseg = (uint32_t)((resp[11] << 24) | (resp[12] << 16) | (resp[13] << 8) | resp[14]);
        trk->active_dataseg = (uint32_t)((resp[15] << 24) | (resp[16] << 16) | (resp[17] << 8) | resp[18]);
        printf("[+] Process created: PID=0x%08X TID=0x%08X CODESEG=0x%08X DATASEG=0x%08X\n",
               trk->active_pid, trk->active_tid, trk->active_codeseg, trk->active_dataseg);
    } else if (len >= 11) {
        trk->active_pid = (uint32_t)((resp[3] << 24) | (resp[4] << 16) | (resp[5] << 8) | resp[6]);
        trk->active_tid = (uint32_t)((resp[7] << 24) | (resp[8] << 16) | (resp[9] << 8) | resp[10]);
        printf("[+] Process created: PID=0x%08X TID=0x%08X\n", trk->active_pid, trk->active_tid);
    } else {
        printf("[+] Process created!\n");
    }
    return 0;
}

/*
 * Launches an executable on Symbian OS via TRK supervisor
 * (kDSCreateProcess 0x40 → kDSReplyACK → kDSContinue 0x18).
 */
int bb5_trk_launch(bb5_trk_t *trk, const char *exe_path, const char *arguments)
{
    if (trk_create_process(trk, exe_path, arguments) < 0) return -1;

    /*
     * Symbian creates the inferior in stopped state.
     * Resume execution via kDSContinue (0x18) with PID and TID.
     */
    uint8_t resp[TRK_MAX_PAYLOAD];
    uint8_t cont[16];
    size_t cidx = 0;
    cont[cidx++] = TRK_CMD_RESUME; /* 0x18 */
    cont[cidx++] = trk->seq_id++;
    cont[cidx++] = (uint8_t)((trk->active_pid >> 24) & 0xFF);
    cont[cidx++] = (uint8_t)((trk->active_pid >> 16) & 0xFF);
    cont[cidx++] = (uint8_t)((trk->active_pid >> 8) & 0xFF);
    cont[cidx++] = (uint8_t)(trk->active_pid & 0xFF);
    cont[cidx++] = (uint8_t)((trk->active_tid >> 24) & 0xFF);
    cont[cidx++] = (uint8_t)((trk->active_tid >> 16) & 0xFF);
    cont[cidx++] = (uint8_t)((trk->active_tid >> 8) & 0xFF);
    cont[cidx++] = (uint8_t)(trk->active_tid & 0xFF);

    if (bb5_trk_send_packet(trk, cont, cidx) < 0 ||
        trk_recv_response(trk, cont[1], resp, sizeof(resp), 1000) < 3 ||
        trk_result_error_code(resp, 3) != TRK_ERR_NONE) {
        fprintf(stderr, "[!] TRK failed to resume created process\n");
        return -1;
    }
    printf("[+] Process execution resumed!\n\n");

    return 0;
}

/*
 * Create a process and leave it STOPPED for the GDB stub to inspect.
 */
int bb5_trk_launch_stopped(bb5_trk_t *trk, const char *exe_path, const char *arguments)
{
    return trk_create_process(trk, exe_path, arguments);
}

/*
 * Streams live RDebug logs, console prints, and catches crash/panic telemetry.
 */
int bb5_trk_listen_logs(bb5_trk_t *trk, int timeout_ms)
{
    if (timeout_ms < 0)
        printf("[*] Streaming TRK diagnostic & panic telemetry (Ctrl+C to stop)...\n\n");
    else
        printf("[*] Listening for TRK telemetry (%d s)...\n\n", timeout_ms / 1000);

    signal(SIGINT, trk_sigint_handler);
    signal(SIGTERM, trk_sigint_handler);
    g_trk_running = true;
    trk->probing = false;
    trk->verbose = 0;

    uint8_t pkt[TRK_MAX_PAYLOAD];
    struct timespec ts_now;
    clock_gettime(CLOCK_MONOTONIC, &ts_now);
    int64_t now_ms = (int64_t)ts_now.tv_sec * 1000LL + ts_now.tv_nsec / 1000000LL;
    int64_t deadline_ms = (timeout_ms >= 0) ? (now_ms + timeout_ms) : 0;

    while (g_trk_running) {
        int wait_ms = 500;
        if (timeout_ms >= 0) {
            clock_gettime(CLOCK_MONOTONIC, &ts_now);
            now_ms = (int64_t)ts_now.tv_sec * 1000LL + ts_now.tv_nsec / 1000000LL;
            if (now_ms >= deadline_ms) break;
            int64_t rem = deadline_ms - now_ms;
            if (wait_ms > rem) wait_ms = (int)rem;
        }
        int len = bb5_trk_recv_packet(trk, pkt, sizeof(pkt), wait_ms);
        if (len <= 0) continue;

        /* Check if packet is raw ASCII text from RDebug / console */
        bool is_ascii_text = (len > 0);
        int check_len = len;
        while (check_len > 0 && pkt[check_len - 1] == '\0') {
            check_len--;
        }
        if (check_len == 0) is_ascii_text = false;
        for (int i = 0; i < check_len; i++) {
            uint8_t c = pkt[i];
            if (c != '\r' && c != '\n' && c != '\t' && (c < 32 || c > 126)) {
                is_ascii_text = false;
                break;
            }
        }
        if (is_ascii_text) {
            int text_end = check_len;
            while (text_end > 0 && (pkt[text_end - 1] == '\r' || pkt[text_end - 1] == '\n')) {
                text_end--;
            }
            int text_start = 0;
            while (text_start < text_end && (pkt[text_start] == '\r' || pkt[text_start] == '\n')) {
                text_start++;
            }
            if (text_end > text_start) {
                printf("[RDebug] %.*s\n", text_end - text_start, (const char *)&pkt[text_start]);
                fflush(stdout);
            }
            continue;
        }

        uint8_t cmd = pkt[0];

        if (cmd == TRK_LOCAL_TEXT_TRACE) {
            uint16_t trace_len = len >= 3 ? (uint16_t)((pkt[1] << 8) | pkt[2]) : 0;
            if (trace_len + 3 <= (uint16_t)len && trace_len > 8) {
                uint64_t timestamp = 0;
                for (size_t i = 0; i < 8; i++) timestamp = (timestamp << 8) | pkt[3 + i];
                timestamp &= UINT64_C(0x0FFFFFFFFFFFFFFF);
                size_t text_len = trace_len - 8;
                printf("[RDebug %llu.%09llu] %.*s",
                       (unsigned long long)(timestamp / UINT64_C(1000000000)),
                       (unsigned long long)(timestamp % UINT64_C(1000000000)),
                       (int)text_len, (const char *)&pkt[11]);
                if (text_len && pkt[10 + text_len] != '\n') putchar('\n');
                fflush(stdout);
            }
            continue;
        }

        if (cmd == TRK_LOCAL_DEBUG_OUTPUT) {
            if (len >= 3) {
                uint16_t mux = (uint16_t)((pkt[1] << 8) | pkt[2]);
                printf("[OST 0x%04X] %.*s", mux, len - 3, (const char *)&pkt[3]);
                if (len > 3 && pkt[len - 1] != '\n') putchar('\n');
                fflush(stdout);
            }
            continue;
        }

        if (cmd == TRK_CMD_WRITE_FILE || cmd == 0xD1) {
            /* Target-to-host DSWriteFile (0xD0) or DSConsoleWrite / RDebug (0xD1). */
            if (len >= 7) {
                uint16_t str_len = (uint16_t)((pkt[5] << 8) | pkt[6]);
                if (len >= 7 + str_len) {
                    printf("[RDebug] %.*s", str_len, (const char *)&pkt[7]);
                    if (str_len > 0 && pkt[7 + str_len - 1] != '\n') {
                        printf("\n");
                    }
                    fflush(stdout);

                    /* Acknowledge message */
                    uint8_t ack_payload[3] = { TRK_CMD_REPLY_ACK, pkt[1], TRK_ERR_NONE };
                    bb5_trk_send_packet(trk, ack_payload, sizeof(ack_payload));
                }
            } else if (len >= 3) {
                printf("[RDebug] %.*s\n", len - 3, (const char *)&pkt[2]);
                fflush(stdout);
                uint8_t ack_payload[3] = { TRK_CMD_REPLY_ACK, pkt[1], TRK_ERR_NONE };
                bb5_trk_send_packet(trk, ack_payload, sizeof(ack_payload));
            }
            continue;
        } else if (cmd == 0xA0) { /* Qt TrkNotifyCreated */
            if (len >= 12) {
                /* Continue the newly created process/thread using the eight
                   bytes supplied by the notification (PID and TID). */
                uint32_t pid = ((uint32_t)pkt[4] << 24) | ((uint32_t)pkt[5] << 16) |
                               ((uint32_t)pkt[6] << 8) | pkt[7];
                uint32_t tid = ((uint32_t)pkt[8] << 24) | ((uint32_t)pkt[9] << 16) |
                               ((uint32_t)pkt[10] << 8) | pkt[11];
                printf("[TRK] New process/thread: PID=0x%08X TID=0x%08X\n", pid, tid);
                uint8_t cont[10] = { TRK_CMD_RESUME, trk->seq_id++ };
                memcpy(&cont[2], &pkt[4], 8);
                (void)bb5_trk_send_packet(trk, cont, sizeof(cont));
            }
        } else if (cmd == 0xA1 || cmd == 0xA2 || cmd == 0xA6 || cmd == 0xA7) {
            /* Qt acknowledges deleted-item and processor-state events. */
            printf("[TRK notification 0x%02X (%s)]", cmd, trk_cmd_name(cmd));
            for (int i = 2; i < len; i++) printf(" %02X", pkt[i]);
            fputc('\n', stdout);
            fflush(stdout);
            uint8_t ack_payload[3] = { TRK_CMD_REPLY_ACK, pkt[1], TRK_ERR_NONE };
            (void)bb5_trk_send_packet(trk, ack_payload, sizeof(ack_payload));
            if (cmd == 0xA1 && timeout_ms >= 0 && len >= 12 && trk->active_pid != 0) {
                uint32_t del_pid = ((uint32_t)pkt[8] << 24) | ((uint32_t)pkt[9] << 16) |
                                   ((uint32_t)pkt[10] << 8) | pkt[11];
                if (del_pid == trk->active_pid) {
                    clock_gettime(CLOCK_MONOTONIC, &ts_now);
                    int64_t soon = (int64_t)ts_now.tv_sec * 1000LL + ts_now.tv_nsec / 1000000LL + 100;
                    if (soon < deadline_ms) deadline_ms = soon;
                }
            }
        } else if (cmd == TRK_CMD_NOTIFY_STOPPED) {
            /*
             * 0x90 / 0x91: Process / Thread Stopped or Kernel Panic
             * Wire layout:
             * - PC:     pkt[2..5]
             * - PID:    pkt[6..9]
             * - TID:    pkt[10..13]
             * - Reason: pkt[14..15] length + string
             */
            if (len >= 14) {
                uint32_t pc  = (uint32_t)((pkt[2] << 24) | (pkt[3] << 16) | (pkt[4] << 8) | pkt[5]);
                uint32_t pid = (uint32_t)((pkt[6] << 24) | (pkt[7] << 16) | (pkt[8] << 8) | pkt[9]);
                uint32_t tid = (uint32_t)((pkt[10] << 24) | (pkt[11] << 16) | (pkt[12] << 8) | pkt[13]);

                char reason_str[128] = "Unknown Exception / Stop";
                if (len >= 16) {
                    uint16_t rlen = (uint16_t)((pkt[14] << 8) | pkt[15]);
                    if (rlen > 0 && len >= 16 + rlen) {
                        size_t cplen = (rlen < sizeof(reason_str) - 1) ? rlen : sizeof(reason_str) - 1;
                        memcpy(reason_str, &pkt[16], cplen);
                        reason_str[cplen] = '\0';
                    }
                }

                printf("\n\033[1;31m==================== SYMBIAN CRASH REPORT ====================\033[0m\n");
                printf("  Thread ID       : 0x%08X (Process 0x%08X)\n", tid, pid);
                printf("  Program Counter : 0x%08X\n", pc);
                printf("  Reason          : %s\n", reason_str);
                if (strstr(reason_str, "KERN-EXEC 3")) {
                    printf("  Diagnostic      : Null pointer dereference / Unmapped memory fault\n");
                } else if (strstr(reason_str, "USER 42")) {
                    printf("  Diagnostic      : Missing DLL / Unresolved symbol reference\n");
                }
                printf("\033[1;31m=============================================================\033[0m\n\n");
                fflush(stdout);

                /* ACK notification */
                uint8_t ack_payload[3] = { TRK_CMD_REPLY_ACK, pkt[1], TRK_ERR_NONE };
                bb5_trk_send_packet(trk, ack_payload, sizeof(ack_payload));
            }
        } else if (cmd == TRK_CMD_NOTIFY_EXCEPTION || cmd == TRK_CMD_NOTIFY_INTERNAL_ERROR) {
            fprintf(stderr, "[TRK notification 0x%02X (%s)]", cmd, trk_cmd_name(cmd));
            for (int i = 2; i < len; i++) fprintf(stderr, " %02X", pkt[i]);
            fputc('\n', stderr);
            uint8_t ack_payload[3] = { TRK_CMD_REPLY_ACK, pkt[1], TRK_ERR_NONE };
            bb5_trk_send_packet(trk, ack_payload, sizeof(ack_payload));
        } else if (cmd == TRK_CMD_REPLY_ACK) {
            /* Spurious or delayed ACK, ignore */
        } else {
            printf("[TRK pkt len=%d cmd=0x%02X (%s)]", len, cmd, trk_cmd_name(cmd));
            for (int i = 1; i < len; i++) printf(" %02X", pkt[i]);
            putchar('\n');
            fflush(stdout);
        }
    }

    printf("\n[*] Disconnecting from App TRK...\n");
    return 0;
}

/* ========================================================================= */
/* GDB Remote Serial Protocol bridge                                        */
/*                                                                          */
/* Exposes the MetroTRK debugger as a GDB stub on a local TCP port.         */
/* The wire protocol is the GDB Remote Serial Protocol (RSP); the TRK       */
/* protocol (0x10..0x1c) is spoken over the serial tty.  Message formats    */
/* are taken from Qt Creator's SymbianAdapter (TrkGdbAdapter).             */
/* ========================================================================= */

#define TRK_REG_COUNT 16

static uint8_t gdb_csum(const uint8_t *d, size_t n)
{
    uint8_t s = 0;
    for (size_t i = 0; i < n; i++) s += d[i];
    return s;
}

static int gdb_sock_write_all(int fd, const void *buf, size_t n)
{
    const uint8_t *p = (const uint8_t *)buf;
    while (n > 0) {
        ssize_t w = write(fd, p, n);
        if (w <= 0) return -1;
        p += w;
        n -= (size_t)w;
    }
    return 0;
}

/* Send a GDB reply: +$<data>#<checksum> (the '+' is the packet ACK). */
static int gdb_send(int fd, const uint8_t *data, size_t n)
{
    uint8_t cs = gdb_csum(data, n);
    uint8_t pfx[2] = { '+', '$' };
    if (gdb_sock_write_all(fd, pfx, 2) < 0) return -1;
    if (n > 0 && gdb_sock_write_all(fd, data, n) < 0) return -1;
    char end[3];
    end[0] = '#';
    end[1] = "0123456789abcdef"[cs >> 4];
    end[2] = "0123456789abcdef"[cs & 0xf];
    if (gdb_sock_write_all(fd, end, 3) < 0) return -1;
    return 0;
}

static int gdb_send_str(int fd, const char *s)
{
    return gdb_send(fd, (const uint8_t *)s, strlen(s));
}

static int gdb_send_hex(int fd, const uint8_t *bin, size_t n)
{
    static const char hexd[] = "0123456789abcdef";
    uint8_t *hex = (uint8_t *)malloc(n * 2 + 1);
    if (!hex) return -1;
    for (size_t i = 0; i < n; i++) {
        hex[i * 2] = (uint8_t)hexd[bin[i] >> 4];
        hex[i * 2 + 1] = (uint8_t)hexd[bin[i] & 0xf];
    }
    hex[n * 2] = 0;
    int r = gdb_send(fd, hex, n * 2);
    free(hex);
    return r;
}

/* Read one GDB packet. Returns the command length (payload, NUL-terminated),
   or -1 on EOF/error. A bare 0x03 (interrupt) is returned as a 1-byte command. */
/* Read one byte with a 500 ms poll so Ctrl+C (SIGINT -> g_trk_running=false)
   can break out of the blocking read. Returns 1 on data, 0 on poll timeout,
   -1 on error/EOF. */
static int gdb_read_byte(int fd, uint8_t *c)
{
    fd_set fds;
    FD_ZERO(&fds);
    FD_SET(fd, &fds);
    struct timeval tv = { .tv_sec = 0, .tv_usec = 500000 };
    int sel = select(fd + 1, &fds, NULL, NULL, &tv);
    if (sel < 0) return (errno == EINTR) ? 0 : -1;
    if (sel == 0) return 0;
    ssize_t r = read(fd, c, 1);
    if (r <= 0) return -1;
    return 1;
}

static int gdb_read_packet(int fd, uint8_t *out, size_t cap)
{
    size_t pos = 0;
    int in_packet = 0;
    for (;;) {
        uint8_t c;
        int r = gdb_read_byte(fd, &c);
        if (r < 0) return -1;
        if (r == 0) {
            if (!g_trk_running) return -1;
            continue;
        }
        if (!in_packet) {
            if (c == '$') { in_packet = 1; pos = 0; continue; }
            if (c == 0x03) { out[0] = 0x03; return 1; }
            continue; /* skip '+'/'-' acks */
        }
        if (c == '#') {
            uint8_t cs[2];
            if (gdb_read_byte(fd, &cs[0]) != 1 || gdb_read_byte(fd, &cs[1]) != 1)
                return -1;
            out[pos] = 0;
            return (int)pos;
        }
        if (pos + 1 >= cap) return -1;
        out[pos++] = c;
    }
}

/* Read all registers via TRK 0x12. Output is 26 registers * 4 bytes, each
   little-endian (the byte order GDB expects). */
static int trk_gdb_read_regs(bb5_trk_t *trk, uint8_t *out)
{
    uint8_t pkt[32];
    size_t idx = 0;
    pkt[idx++] = TRK_CMD_READ_REGISTERS; /* 0x12 */
    uint8_t token = trk->seq_id++;
    pkt[idx++] = token;
    pkt[idx++] = 0x00; /* register set */
    pkt[idx++] = 0x00; /* first (hi) */
    pkt[idx++] = 0x00; /* first (lo) */
    pkt[idx++] = 0x00; /* last (hi) */
    pkt[idx++] = (uint8_t)(TRK_REG_COUNT - 1); /* last (lo) */
    pkt[idx++] = (uint8_t)((trk->active_pid >> 24) & 0xff);
    pkt[idx++] = (uint8_t)((trk->active_pid >> 16) & 0xff);
    pkt[idx++] = (uint8_t)((trk->active_pid >> 8) & 0xff);
    pkt[idx++] = (uint8_t)(trk->active_pid & 0xff);
    pkt[idx++] = (uint8_t)((trk->active_tid >> 24) & 0xff);
    pkt[idx++] = (uint8_t)((trk->active_tid >> 16) & 0xff);
    pkt[idx++] = (uint8_t)((trk->active_tid >> 8) & 0xff);
    pkt[idx++] = (uint8_t)(trk->active_tid & 0xff);

    if (bb5_trk_send_packet(trk, pkt, idx) < 0) return -1;

    uint8_t resp[TRK_MAX_PAYLOAD];
    int len = trk_recv_response(trk, token, resp, sizeof(resp), 3000);
    if (len < 3 || resp[0] != TRK_CMD_REPLY_ACK || resp[2] != TRK_ERR_NONE) {
        fprintf(stderr, "[!] TRK ReadRegisters failed: len=%d op=0x%02X err=0x%02X\n",
                len, len >= 1 ? resp[0] : 0xFF, len >= 3 ? resp[2] : 0xFF);
        return -1;
    }
    fprintf(stderr, "[*] ReadRegisters OK: %d bytes\n", len);

    /* resp[3..] = registers, big-endian. Reverse to little-endian for GDB. */
    const uint8_t *d = resp + 3;
    for (int i = 0; i < TRK_REG_COUNT; i++) {
        out[i * 4 + 0] = d[3];
        out[i * 4 + 1] = d[2];
        out[i * 4 + 2] = d[1];
        out[i * 4 + 3] = d[0];
        d += 4;
    }
    return 0;
}

/* Continue (0x18) or Step (0x19). After the command is acknowledged we wait
   for a 0x90 (NotifyStopped) and report the stop to GDB. */
static int trk_gdb_resume(bb5_trk_t *trk, int fd, uint8_t cmd, uint32_t step_pc)
{
    uint8_t pkt[32];
    size_t idx = 0;
    pkt[idx++] = cmd;
    uint8_t token = trk->seq_id++;
    pkt[idx++] = token;
    if (cmd == TRK_CMD_STEP) {
        /* Step (0x19): options, start address, end address, pid, tid. */
        pkt[idx++] = 0x01; /* options */
        pkt[idx++] = (uint8_t)((step_pc >> 24) & 0xff);
        pkt[idx++] = (uint8_t)((step_pc >> 16) & 0xff);
        pkt[idx++] = (uint8_t)((step_pc >> 8) & 0xff);
        pkt[idx++] = (uint8_t)(step_pc & 0xff);
        pkt[idx++] = 0xff; pkt[idx++] = 0xff; pkt[idx++] = 0xff; pkt[idx++] = 0xff; /* end = -1 */
    }
    /* Continue (0x18) uses the short form: pid, tid (matches bb5_trk_launch). */
    pkt[idx++] = (uint8_t)((trk->active_pid >> 24) & 0xff);
    pkt[idx++] = (uint8_t)((trk->active_pid >> 16) & 0xff);
    pkt[idx++] = (uint8_t)((trk->active_pid >> 8) & 0xff);
    pkt[idx++] = (uint8_t)(trk->active_pid & 0xff);
    pkt[idx++] = (uint8_t)((trk->active_tid >> 24) & 0xff);
    pkt[idx++] = (uint8_t)((trk->active_tid >> 16) & 0xff);
    pkt[idx++] = (uint8_t)((trk->active_tid >> 8) & 0xff);
    pkt[idx++] = (uint8_t)(trk->active_tid & 0xff);

    if (bb5_trk_send_packet(trk, pkt, idx) < 0) { gdb_send_str(fd, "E01"); return -1; }

    /* Wait for ACK, then for the stop notification. */
    uint8_t resp[TRK_MAX_PAYLOAD];
    if (trk_recv_response(trk, token, resp, sizeof(resp), 3000) < 0) {
        gdb_send_str(fd, "E01");
        return -1;
    }
    /* Now wait for NotifyStopped (0x90) or NotifyException (0x91). */
    for (int i = 0; i < 200 && g_trk_running; i++) {
        int len = bb5_trk_recv_packet(trk, resp, sizeof(resp), 100);
        if (len < 2) continue;
        if (resp[0] == TRK_CMD_NOTIFY_STOPPED || resp[0] == TRK_CMD_NOTIFY_EXCEPTION) {
            uint8_t ack[] = { TRK_CMD_REPLY_ACK, resp[1], TRK_ERR_NONE };
            bb5_trk_send_packet(trk, ack, sizeof(ack));
            gdb_send_str(fd, "S05");
            return 0;
        }
        if (resp[0] == TRK_CMD_REPLY_ACK && resp[1] == token) {
            gdb_send_str(fd, "S05");
            return 0;
        }
    }
    gdb_send_str(fd, "S05");
    return 0;
}

int bb5_trk_gdb_proxy(bb5_trk_t *trk, uint16_t port)
{
    signal(SIGINT, trk_sigint_handler);
    signal(SIGTERM, trk_sigint_handler);
    g_trk_running = true;

    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) {
        perror("socket");
        return -1;
    }
    int one = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(srv);
        return -1;
    }
    if (listen(srv, 1) < 0) {
        perror("listen");
        close(srv);
        return -1;
    }

    fprintf(stderr, "[*] GDB stub listening on 127.0.0.1:%u (target remote :%u)\n", port, port);
    fprintf(stderr, "[*] Waiting for GDB connection (Ctrl+C to stop)...\n");

    /* Poll accept() so Ctrl+C can break out of the blocking wait. */
    int cli = -1;
    while (g_trk_running && cli < 0) {
        fd_set fds;
        FD_ZERO(&fds);
        FD_SET(srv, &fds);
        struct timeval tv = { .tv_sec = 0, .tv_usec = 500000 };
        int sel = select(srv + 1, &fds, NULL, NULL, &tv);
        if (sel < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (sel == 0) continue;
        cli = accept(srv, NULL, NULL);
    }
    if (cli < 0) {
        fprintf(stderr, "[*] GDB stub stopped.\n");
        close(srv);
        return 0;
    }
    int nodelay = 1;
    setsockopt(cli, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
    fprintf(stderr, "[+] GDB connected.\n");

    uint8_t regs[TRK_REG_COUNT * 4];
    memset(regs, 0, sizeof(regs));
    uint8_t cmd[512];

    while (g_trk_running) {
        int clen = gdb_read_packet(cli, cmd, sizeof(cmd));
        if (clen < 0) break;

        /* interrupt */
        if (clen == 1 && cmd[0] == 0x03) {
            uint8_t pkt[16];
            size_t idx = 0;
            pkt[idx++] = TRK_CMD_STOP; /* 0x1A */
            pkt[idx++] = trk->seq_id++;
            pkt[idx++] = 0x02; /* scope: thread */
            pkt[idx++] = (uint8_t)((trk->active_pid >> 24) & 0xff);
            pkt[idx++] = (uint8_t)((trk->active_pid >> 16) & 0xff);
            pkt[idx++] = (uint8_t)((trk->active_pid >> 8) & 0xff);
            pkt[idx++] = (uint8_t)(trk->active_pid & 0xff);
            pkt[idx++] = (uint8_t)((trk->active_tid >> 24) & 0xff);
            pkt[idx++] = (uint8_t)((trk->active_tid >> 16) & 0xff);
            pkt[idx++] = (uint8_t)((trk->active_tid >> 8) & 0xff);
            pkt[idx++] = (uint8_t)(trk->active_tid & 0xff);
            bb5_trk_send_packet(trk, pkt, idx);
            gdb_send_str(cli, "S05");
            continue;
        }

        const char *c = (const char *)cmd;

        if (!strcmp(c, "?")) {
            gdb_send_str(cli, "S05");
        } else if (!strcmp(c, "!")) {
            gdb_send_str(cli, "OK");
        } else if (!strcmp(c, "qAttached")) {
            gdb_send_str(cli, "1");
        } else if (!strncmp(c, "qC", 2)) {
            gdb_send_str(cli, "QC1");
        } else if (!strncmp(c, "qSupported", 10)) {
            gdb_send_str(cli, "PacketSize=7cf;QPassSignals+;qXfer:features:read+");
        } else if (!strcmp(c, "qOffsets")) {
            gdb_send_str(cli, "TextSeg=0;DataSeg=0");
        } else if (!strcmp(c, "qSymbol::")) {
            gdb_send_str(cli, "OK");
        } else if (!strncmp(c, "qXfer:features:read:target.xml:", 30)) {
            gdb_send_str(cli, "l<target><architecture>symbianelf</architecture></target>");
        } else if (!strcmp(c, "QStartNoAckMode")) {
            gdb_send_str(cli, "OK");
        } else if (!strncmp(c, "QPassSignals", 12)) {
            gdb_send_str(cli, "OK");
        } else if (!strncmp(c, "Hg", 2) || !strncmp(c, "Hc", 2)) {
            gdb_send_str(cli, "OK");
        } else if (!strncmp(c, "m", 1)) {
            uint32_t addr = 0, len = 0;
            if (sscanf(c, "m%x,%x", &addr, &len) == 2 && len > 0) {
                if (len > 2048) len = 2048;
                uint8_t *buf = (uint8_t *)malloc(len);
                int r = buf ? bb5_trk_read_memory(trk, addr, (uint16_t)len, buf) : -1;
                if (r > 0) gdb_send_hex(cli, buf, (size_t)r);
                else gdb_send_str(cli, "E20");
                free(buf);
            } else {
                gdb_send_str(cli, "E20");
            }
        } else if (!strncmp(c, "M", 1)) {
            uint32_t addr = 0, len = 0;
            const char *colon = strchr(c, ':');
            if (colon && sscanf(c, "M%x,%x:", &addr, &len) == 2 && len > 0) {
                size_t hexlen = strlen(colon + 1);
                if (hexlen >= len * 2) {
                    uint8_t *buf = (uint8_t *)malloc(len);
                    for (uint32_t i = 0; i < len; i++) {
                        char h[3] = { colon[1 + i * 2], colon[2 + i * 2], 0 };
                        buf[i] = (uint8_t)strtoul(h, NULL, 16);
                    }
                    int r = bb5_trk_write_memory(trk, addr, (uint16_t)len, buf);
                    free(buf);
                    gdb_send_str(cli, r == 0 ? "OK" : "E20");
                } else gdb_send_str(cli, "E20");
            } else {
                gdb_send_str(cli, "E20");
            }
        } else if (!strcmp(c, "g")) {
            if (trk_gdb_read_regs(trk, regs) == 0) {
                gdb_send_hex(cli, regs, 16 * 4); /* GDB 'g' expects the 16 GPRs */
            } else {
                gdb_send_str(cli, "E01");
            }
        } else if (!strncmp(c, "p", 1)) {
            uint32_t n = 0;
            if (sscanf(c, "p%x", &n) == 1 && n < 16) {
                gdb_send_hex(cli, &regs[n * 4], 4);
            } else {
                gdb_send_str(cli, "E01");
            }
        } else if (!strncmp(c, "c", 1) || !strncmp(c, "C", 1) || !strcmp(c, "vCont;c")) {
            trk_gdb_resume(trk, cli, TRK_CMD_RESUME, 0);
        } else if (!strcmp(c, "s")) {
            /* step from the PC we last saw (register 15) */
            uint32_t pc = ((uint32_t)regs[15 * 4 + 0]) |
                          ((uint32_t)regs[15 * 4 + 1] << 8) |
                          ((uint32_t)regs[15 * 4 + 2] << 16) |
                          ((uint32_t)regs[15 * 4 + 3] << 24);
            trk_gdb_resume(trk, cli, TRK_CMD_STEP, pc);
        } else if (!strcmp(c, "vCont?")) {
            gdb_send_str(cli, "vCont;c;C;s;S");
        } else if (!strncmp(c, "Z0,", 3) || !strncmp(c, "Z1,", 3)) {
            uint32_t addr = 0, len = 0;
            if (sscanf(c, "Z%*u,%x,%x", &addr, &len) == 2) {
                uint8_t pkt[32];
                size_t idx = 0;
                pkt[idx++] = TRK_CMD_SET_BREAK; /* 0x1B */
                uint8_t token = trk->seq_id++;
                pkt[idx++] = token;
                pkt[idx++] = 0x82; /* break type */
                pkt[idx++] = 0x00; /* options / ARM mode */
                pkt[idx++] = (uint8_t)((addr >> 24) & 0xff);
                pkt[idx++] = (uint8_t)((addr >> 16) & 0xff);
                pkt[idx++] = (uint8_t)((addr >> 8) & 0xff);
                pkt[idx++] = (uint8_t)(addr & 0xff);
                pkt[idx++] = 0x00; pkt[idx++] = 0x00; pkt[idx++] = 0x00; pkt[idx++] = 0x01; /* length = 1 */
                pkt[idx++] = 0x00; pkt[idx++] = 0x00; pkt[idx++] = 0x00; pkt[idx++] = 0x00; /* count = 0 */
                pkt[idx++] = (uint8_t)((trk->active_pid >> 24) & 0xff);
                pkt[idx++] = (uint8_t)((trk->active_pid >> 16) & 0xff);
                pkt[idx++] = (uint8_t)((trk->active_pid >> 8) & 0xff);
                pkt[idx++] = (uint8_t)(trk->active_pid & 0xff);
                pkt[idx++] = 0xff; pkt[idx++] = 0xff; pkt[idx++] = 0xff; pkt[idx++] = 0xff;
                if (bb5_trk_send_packet(trk, pkt, idx) < 0) {
                    gdb_send_str(cli, "E01");
                } else {
                    uint8_t resp[TRK_MAX_PAYLOAD];
                    int rlen = trk_recv_response(trk, token, resp, sizeof(resp), 3000);
                    if (rlen >= 3 && resp[0] == TRK_CMD_REPLY_ACK && resp[2] == TRK_ERR_NONE) {
                        gdb_send_str(cli, "OK");
                    } else {
                        fprintf(stderr, "[!] SetBreak failed: len=%d err=0x%02X\n",
                                rlen, rlen >= 3 ? resp[2] : 0xFF);
                        gdb_send_str(cli, "E01");
                    }
                }
            } else {
                gdb_send_str(cli, "E01");
            }
        } else if (!strncmp(c, "z0,", 3) || !strncmp(c, "z1,", 3)) {
            gdb_send_str(cli, "OK");
        } else if (!strcmp(c, "D") || !strcmp(c, "k") || !strncmp(c, "vKill", 5)) {
            gdb_send_str(cli, "OK");
            if (!strcmp(c, "k") || !strncmp(c, "vKill", 5)) {
                uint8_t pkt[16];
                size_t idx = 0;
                pkt[idx++] = TRK_CMD_TERMINATE_PROCESS; /* 0x41 */
                pkt[idx++] = trk->seq_id++;
                pkt[idx++] = 0x00;
                pkt[idx++] = 0x00; /* sub-command: delete process */
                pkt[idx++] = (uint8_t)((trk->active_pid >> 24) & 0xff);
                pkt[idx++] = (uint8_t)((trk->active_pid >> 16) & 0xff);
                pkt[idx++] = (uint8_t)((trk->active_pid >> 8) & 0xff);
                pkt[idx++] = (uint8_t)(trk->active_pid & 0xff);
                bb5_trk_send_packet(trk, pkt, idx);
            }
            break;
        } else {
            /* Unknown packet: return an empty reply so GDB can continue. */
            gdb_send(cli, (const uint8_t *)"", 0);
        }
    }

    fprintf(stderr, "[*] GDB disconnected.\n");
    close(cli);
    close(srv);
    return 0;
}
