/*
 * bb5_trk.h — Symbian MetroTRK 3.5 Client Engine for Nokia BB5
 * Supports App TRK debugging, process launching, live log streaming (RDebug),
 * crash telemetry (User::Panic, KERN-EXEC), and SISX software installation.
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

#ifndef BB5_TRK_H
#define BB5_TRK_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "bb5_common.h"

/* Framing constants */
#define TRK_DELIMITER               0x7E
#define TRK_ESCAPE                  0x7D
#define TRK_XOR                     0x20

/* MIPI OST (Open System Trace) Framing Constants for Symbian S60 3.2 USB */
#define TRK_OST_FLAG_BYTE           0x01
#define TRK_OST_PROT_TRK            0x90

#define TRK_MAX_PAYLOAD             2176
#define TRK_MAX_FRAME               (TRK_MAX_PAYLOAD * 2 + 8)
#define TRK_RX_BUFFER_SIZE          (TRK_MAX_FRAME * 2)

/* MetroTRK 3.5 Core Command IDs (Generic Metrowerks / Freescale TRK) */
#define TRK_CMD_PING                0x00
#define TRK_CMD_CONNECT             0x01
#define TRK_CMD_DISCONNECT          0x02
#define TRK_CMD_RESET               0x03
#define TRK_CMD_VERSIONS            0x04
#define TRK_CMD_SUPPORT_MASK        0x05
#define TRK_CMD_CPU_TYPE            0x06
#define TRK_CMD_READ_MEMORY         0x10
#define TRK_CMD_WRITE_MEMORY        0x11
#define TRK_CMD_READ_REGISTERS      0x12
#define TRK_CMD_WRITE_REGISTERS     0x13
#define TRK_CMD_RESUME              0x18
#define TRK_CMD_STEP                0x19
#define TRK_CMD_STOP                0x1A
#define TRK_CMD_SET_BREAK           0x1B
#define TRK_CMD_CLEAR_BREAK         0x1C

/* Nokia / Symbian OS Extended Commands (0x40 - 0x50, verified via Qt Creator symbianutils) */
#define TRK_CMD_CREATE_PROCESS      0x40
#define TRK_CMD_TERMINATE_PROCESS   0x41
#define TRK_CMD_RESUME_THREAD       0x42
#define TRK_CMD_WRITE_FILE_CHUNK    0x48
#define TRK_CMD_READ_FILE_CHUNK     0x49
#define TRK_CMD_OPEN_FILE           0x4A
#define TRK_CMD_CLOSE_FILE          0x4B
#define TRK_CMD_INSTALL_SILENT      0x4D
#define TRK_CMD_INSTALL_UI          0x4E

/* Notification & Reply IDs */
#define TRK_CMD_REPLY_ACK           0x80
#define TRK_CMD_NOTIFY_STOPPED      0x90
#define TRK_CMD_NOTIFY_EXCEPTION    0x91
#define TRK_CMD_NOTIFY_INTERNAL_ERROR 0x92
#define TRK_CMD_WRITE_FILE          0xD0
#define TRK_LOCAL_DEBUG_OUTPUT      0xFD
#define TRK_LOCAL_TEXT_TRACE        0xFE
#define TRK_CMD_REPLY_NAK           0xFF

/* Error Codes */
#define TRK_ERR_NONE                0x00
#define TRK_ERR_GENERAL             0x01
#define TRK_ERR_PACKET_SIZE         0x02
#define TRK_ERR_ESCAPE              0x04
#define TRK_ERR_BAD_FCS             0x05
#define TRK_ERR_OVERFLOW            0x06
#define TRK_ERR_UNSUPPORTED_CMD     0x10
#define TRK_ERR_PARAMETER           0x11
#define TRK_ERR_UNSUPPORTED_OPT     0x12
#define TRK_ERR_INVALID_MEM_RANGE   0x13
#define TRK_ERR_INVALID_REG_RANGE   0x14
#define TRK_ERR_EXCEPTION           0x15
#define TRK_ERR_NOT_STOPPED         0x16

typedef enum {
    TRK_TRANSPORT_AUTO = 0,
    TRK_TRANSPORT_TTY,
    TRK_TRANSPORT_LIBUSB
} bb5_trk_transport_t;

typedef struct {
    bb5_trk_transport_t transport;
    int                 tty_fd;
    char                tty_path[128];

    /* libusb transport */
    bb5_context_t      *usb_ctx;
    int                 ep_out;
    int                 ep_in;
    int                 iface_ctrl;
    int                 iface_data;

    uint8_t             seq_id;
    char                version_str[128];
    uint8_t             major_ver;
    uint8_t             minor_ver;
    bool                use_ost_framing;
    uint8_t             rx_buf[TRK_RX_BUFFER_SIZE];
    size_t              rx_len;
    bool                supported;
    bool                connected;
    bool                probing;
    bool                link_establishment;
    int                 verbose;

    /* Process under debug */
    uint32_t            active_pid;
    uint32_t            active_tid;
    uint32_t            active_codeseg;
    uint32_t            active_dataseg;
} bb5_trk_t;

/* Framing utilities */
size_t bb5_trk_encode_frame(const uint8_t *payload, size_t payload_len,
                            uint8_t *out_frame, size_t max_out_len);
size_t bb5_trk_encode_frame_ext(const uint8_t *payload, size_t payload_len,
                                uint8_t *out_frame, size_t max_out_len, bool ost_framing);
bool   bb5_trk_decode_frame(const uint8_t *raw_data, size_t raw_len,
                            uint8_t *payload_out, size_t *payload_len_out);

/* Core Client API */
int  bb5_trk_open(bb5_trk_t *trk, bb5_context_t *ctx, const char *preferred_port);
void bb5_trk_close(bb5_trk_t *trk);

int  bb5_trk_send_packet(bb5_trk_t *trk, const uint8_t *payload, size_t len);
int  bb5_trk_recv_packet(bb5_trk_t *trk, uint8_t *out_payload, size_t max_len, int timeout_ms);

int  bb5_trk_connect(bb5_trk_t *trk);
int  bb5_trk_launch(bb5_trk_t *trk, const char *exe_path, const char *arguments);
int  bb5_trk_launch_stopped(bb5_trk_t *trk, const char *exe_path, const char *arguments);
int  bb5_trk_listen_logs(bb5_trk_t *trk, int timeout_ms);
int  bb5_trk_remote_file_exists(bb5_trk_t *trk, const char *remote_path);
int  bb5_trk_upload_file(bb5_trk_t *trk, const char *local_path, const char *remote_path);
int  bb5_trk_download_file(bb5_trk_t *trk, const char *remote_path, const char *local_path);
int  bb5_trk_read_memory(bb5_trk_t *trk, uint32_t addr, uint16_t length, uint8_t *out_data);
int  bb5_trk_write_memory(bb5_trk_t *trk, uint32_t addr, uint16_t length, const uint8_t *in_data);
int  bb5_trk_install_sis(bb5_trk_t *trk, const char *sis_path, char target_drive);

/* GDB Remote Serial Protocol bridge: exposes the MetroTRK debugger as a GDB
   stub on the given TCP port.  GDB connects with "target remote :<port>". */
int  bb5_trk_gdb_proxy(bb5_trk_t *trk, uint16_t port);

#endif /* BB5_TRK_H */
