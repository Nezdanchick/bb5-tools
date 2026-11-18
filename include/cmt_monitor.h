/*
 * bb5-tools — Module 3: CMT Modem Monitor & Watchdog Killer
 *
 * Communicates with the CMT (Baseband Modem processor) via ISI/Phonet protocol
 * to monitor health messages, intercept shutdown/reset requests, and transmit
 * periodic Heartbeat packets to prevent watchdog resets.
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

#ifndef BB5_CMT_MONITOR_H
#define BB5_CMT_MONITOR_H

#include "bb5_common.h"

/* Start continuous watchdog killer loop in background / foreground */
int cmt_monitor_run_heartbeat_loop(bb5_context_t *ctx, int interval_sec);

/* Send single keep-alive / heartbeat packet to CMT */
int cmt_monitor_send_heartbeat(bb5_context_t *ctx);

/* Query and display CMT modem power status, reset counters, and watchdog flags */
int cmt_monitor_query_status(bb5_context_t *ctx);

/* Force modem to enter low-power RF off / sleep mode */
int cmt_monitor_send_sleep_command(bb5_context_t *ctx);

#endif /* BB5_CMT_MONITOR_H */
