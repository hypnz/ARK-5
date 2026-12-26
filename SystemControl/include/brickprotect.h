/*
 * Brick Protection System for ARK-5 Custom Firmware
 *
 * Provides multiple layers of protection against bricking:
 * 1. Boot watchdog — tracks consecutive failed boots, auto-enters recovery
 * 2. Settings backup/restore — backup SETTINGS.TXT before changes
 * 3. Config validation — clamp SEConfigARK values to safe ranges
 * 4. Flash write guard — hook sceIoOpen to log/block dangerous flash writes
 * 5. Module integrity check — verify critical modules exist at boot
 */

#ifndef BRICKPROTECT_H
#define BRICKPROTECT_H

#include <pspsdk.h>
#include <systemctrl_se.h>

/* Maximum consecutive failed boots before forcing recovery mode */
#define BRICK_PROTECT_MAX_FAILS 3

/* Boot counter file name (stored alongside SETTINGS.TXT on ark path) */
#define BRICK_PROTECT_BOOTCNT "BOOTCNT.BIN"

/* Settings backup file name */
#define BRICK_PROTECT_SETTINGS_BAK "SETTINGS.BAK"

/* Boot counter magic to validate the file */
#define BOOTCNT_MAGIC 0x424F4F54 /* "BOOT" */

/* Boot counter file structure */
typedef struct {
    u32 magic;        /* BOOTCNT_MAGIC */
    u32 fail_count;   /* consecutive failed boot count */
    u32 total_boots;  /* total boot count (informational) */
    u32 checksum;     /* simple checksum for integrity */
} BootCounter;

/*
 * Initialize the brick protection system.
 * Called from syspatch.c when the system has booted and brick_protect is enabled.
 *
 * Actions performed:
 * - Reads boot counter; if >= MAX_FAILS, forces recovery mode
 * - Increments boot counter (marks boot as "in progress")
 * - Backs up SETTINGS.TXT to SETTINGS.BAK
 * - Validates all SEConfigARK fields (clamps out-of-range values)
 * - Installs flash write guard hooks
 * - Verifies critical module files exist
 * - On successful boot completion, clears the boot counter
 */
void brickProtectInit(void);

/*
 * Lightweight validation only — no file I/O.
 * Called on every normal boot to clamp config fields.
 * Full protection (brickProtectInit) is reserved for flash stage.
 */
void brickProtectValidateOnly(void);

/*
 * Mark the current boot as successful.
 * Called after system has fully booted and is stable.
 * Resets the consecutive fail counter to 0.
 */
void brickProtectBootSuccess(void);

/*
 * Validate and clamp all SEConfigARK fields to safe ranges.
 * Called during init to prevent corrupted config from bricking.
 */
void brickProtectValidateConfig(SEConfigARK *config);

/*
 * Backup SETTINGS.TXT to SETTINGS.BAK.
 * Returns 0 on success, negative on failure.
 */
int brickProtectBackupSettings(void);

/*
 * Restore SETTINGS.TXT from SETTINGS.BAK.
 * Returns 0 on success, negative on failure.
 */
int brickProtectRestoreSettings(void);

#endif /* BRICKPROTECT_H */
