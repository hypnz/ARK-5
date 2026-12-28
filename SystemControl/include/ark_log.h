/*
 * ark_log.h - Global lightweight logger for ARK-5
 *
 * Writes timestamped diagnostic lines to ms0:/ark5.log with:
 *   - Re-entrancy guard (safe to call inside IO/cache/FS hooks)
 *   - Automatic 64 KB log rotation (never fills Memory Stick)
 *   - Early-boot guard (skips ms0: writes until system is booted)
 *   - k1 clearing (safe from both kernel and user contexts)
 *   - Zero newlib/snprintf stack bloat (freestanding formatter)
 */

#ifndef __ARK_LOG_H__
#define __ARK_LOG_H__

#include <psptypes.h>

#define ARK_LOG_PATH       "ms0:/ark5.log"
#define ARK_LOG_MAX_SIZE   (64 * 1024)

#define NID_sctrlArkLog    0xA1B2C301
#define NID_sctrlArkLogHex 0xA1B2C302

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Write a tagged message line to ms0:/ark5.log:
 *   [uptime_ms] [tag] msg\n
 */
void sctrlArkLog(const char *tag, const char *msg);

/**
 * Write a tagged label + 32-bit hex value to ms0:/ark5.log:
 *   [uptime_ms] [tag] label=0xXXXXXXXX\n
 */
void sctrlArkLogHex(const char *tag, const char *label, u32 val);

#ifdef __cplusplus
}
#endif

#endif /* __ARK_LOG_H__ */
