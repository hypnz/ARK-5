/*
 * Brick Protection System for ARK-5 Custom Firmware
 *
 * Multi-layer protection against bricking:
 * 1. Boot watchdog with persistent counter
 * 2. Settings file backup/restore
 * 3. Config value validation and clamping
 * 4. Flash write guard (logs writes to flash0:/flash1:)
 * 5. Critical module integrity verification
 */

#include <stdio.h>
#include <string.h>
#include <pspsdk.h>
#include <pspkernel.h>
#include <pspiofilemgr.h>

#include <cfwmacros.h>
#include <systemctrl.h>
#include <systemctrl_se.h>
#include <systemctrl_ark.h>

#include "brickprotect.h"

extern ARKConfig ark_config;
extern SEConfigARK se_config;

/* Original sceIoOpen function pointer for flash write guard */
static SceUID (*orig_sceIoOpen)(const char *, int, SceMode) = NULL;

/* Flag to track if boot success has been signaled */
static int boot_success_signaled = 0;

/* ----------------------------------------------------------------
 * Utility: compute simple checksum for boot counter integrity
 * ---------------------------------------------------------------- */
static u32 computeBootCounterChecksum(const BootCounter *bc)
{
    return bc->magic ^ bc->fail_count ^ bc->total_boots ^ 0xDEADBEEF;
}

/* ----------------------------------------------------------------
 * Utility: build full path from ark_config.arkpath + filename
 * ---------------------------------------------------------------- */
static void buildArkPath(char *out, int out_size, const char *filename)
{
    int len;

    out[0] = '\0';
    strncpy(out, ark_config.arkpath, out_size - 1);
    out[out_size - 1] = '\0';

    len = strlen(out);
    if (len > 0 && len < out_size - 1 && out[len - 1] != '/') {
        out[len] = '/';
        out[len + 1] = '\0';
        len++;
    }

    if (len < out_size - 1) {
        strncpy(out + len, filename, out_size - 1 - len);
        out[out_size - 1] = '\0';
    }
}

/* ----------------------------------------------------------------
 * Boot Counter: read/write/clear
 * ---------------------------------------------------------------- */
static int readBootCounter(BootCounter *bc)
{
    char path[128];
    SceUID fd;
    int bytes_read;

    buildArkPath(path, sizeof(path), BRICK_PROTECT_BOOTCNT);

    fd = sceIoOpen(path, PSP_O_RDONLY, 0);
    if (fd < 0) {
        /* File doesn't exist yet — first boot with brick protection */
        memset(bc, 0, sizeof(BootCounter));
        bc->magic = BOOTCNT_MAGIC;
        bc->checksum = computeBootCounterChecksum(bc);
        return -1;
    }

    bytes_read = sceIoRead(fd, bc, sizeof(BootCounter));
    sceIoClose(fd);

    if (bytes_read != sizeof(BootCounter)) {
        memset(bc, 0, sizeof(BootCounter));
        bc->magic = BOOTCNT_MAGIC;
        bc->checksum = computeBootCounterChecksum(bc);
        return -2;
    }

    /* Validate magic and checksum */
    if (bc->magic != BOOTCNT_MAGIC ||
        bc->checksum != computeBootCounterChecksum(bc)) {
        /* Corrupted counter — reset to safe state */
        memset(bc, 0, sizeof(BootCounter));
        bc->magic = BOOTCNT_MAGIC;
        bc->checksum = computeBootCounterChecksum(bc);
        return -3;
    }

    return 0;
}

static int writeBootCounter(const BootCounter *bc)
{
    char path[128];
    SceUID fd;
    int bytes_written;

    buildArkPath(path, sizeof(path), BRICK_PROTECT_BOOTCNT);

    fd = sceIoOpen(path, PSP_O_WRONLY | PSP_O_CREAT | PSP_O_TRUNC, 0777);
    if (fd < 0) {
        return fd;
    }

    bytes_written = sceIoWrite(fd, bc, sizeof(BootCounter));
    sceIoClose(fd);

    return (bytes_written == sizeof(BootCounter)) ? 0 : -1;
}

/* ----------------------------------------------------------------
 * Settings Backup / Restore
 * ---------------------------------------------------------------- */
int brickProtectBackupSettings(void)
{
    char src_path[128];
    char dst_path[128];
    SceUID src_fd, dst_fd;
    char buf[512];
    int bytes_read;

    buildArkPath(src_path, sizeof(src_path), "SETTINGS.TXT");
    buildArkPath(dst_path, sizeof(dst_path), BRICK_PROTECT_SETTINGS_BAK);

    /* Check if source exists */
    src_fd = sceIoOpen(src_path, PSP_O_RDONLY, 0);
    if (src_fd < 0) {
        return src_fd; /* No settings to backup */
    }

    dst_fd = sceIoOpen(dst_path, PSP_O_WRONLY | PSP_O_CREAT | PSP_O_TRUNC, 0777);
    if (dst_fd < 0) {
        sceIoClose(src_fd);
        return dst_fd;
    }

    /* Copy file contents */
    while ((bytes_read = sceIoRead(src_fd, buf, sizeof(buf))) > 0) {
        int bytes_written = sceIoWrite(dst_fd, buf, bytes_read);
        if (bytes_written != bytes_read) {
            sceIoClose(src_fd);
            sceIoClose(dst_fd);
            return -1;
        }
    }

    sceIoClose(src_fd);
    sceIoClose(dst_fd);
    return 0;
}

int brickProtectRestoreSettings(void)
{
    char src_path[128];
    char dst_path[128];
    SceUID src_fd, dst_fd;
    char buf[512];
    int bytes_read;

    buildArkPath(src_path, sizeof(src_path), BRICK_PROTECT_SETTINGS_BAK);
    buildArkPath(dst_path, sizeof(dst_path), "SETTINGS.TXT");

    /* Check if backup exists */
    src_fd = sceIoOpen(src_path, PSP_O_RDONLY, 0);
    if (src_fd < 0) {
        return src_fd; /* No backup to restore */
    }

    dst_fd = sceIoOpen(dst_path, PSP_O_WRONLY | PSP_O_CREAT | PSP_O_TRUNC, 0777);
    if (dst_fd < 0) {
        sceIoClose(src_fd);
        return dst_fd;
    }

    /* Copy file contents */
    while ((bytes_read = sceIoRead(src_fd, buf, sizeof(buf))) > 0) {
        int bytes_written = sceIoWrite(dst_fd, buf, bytes_read);
        if (bytes_written != bytes_read) {
            sceIoClose(src_fd);
            sceIoClose(dst_fd);
            return -1;
        }
    }

    sceIoClose(src_fd);
    sceIoClose(dst_fd);
    return 0;
}

/* ----------------------------------------------------------------
 * Config Validation: clamp all SEConfigARK fields to safe ranges
 * ---------------------------------------------------------------- */
void brickProtectValidateConfig(SEConfigARK *config)
{
    if (!config) return;

    /* Boolean fields: clamp to 0/1 */
    if (config->usbcharge > 1)       config->usbcharge = 1;
    if (config->qaflags > 1)         config->qaflags = 1;
    if (config->msspeed > 3)         config->msspeed = 1;
    if (config->disable_pause > 1)   config->disable_pause = 1;
    if (config->hidedlc > 1)         config->hidedlc = 1;
    if (config->hidemac > 1)         config->hidemac = 1;
    if (config->noumd > 1)           config->noumd = 1;
    if (config->deadef > 1)          config->deadef = 1;
    if (config->noanalog > 1)        config->noanalog = 1;
    if (config->vitamute > 1)        config->vitamute = 1;
    if (config->hibblock > 1)        config->hibblock = 1;
    if (config->oldplugin > 1)       config->oldplugin = 1;
    if (config->noled > 1)           config->noled = 1;
    if (config->dns > 1)             config->dns = 1;
    if (config->certs > 1)           config->certs = 1;
    if (config->exfat > 1)           config->exfat = 1;
    if (config->fps_patch > 1)       config->fps_patch = 1;
    if (config->battery_step_down > 1) config->battery_step_down = 1;
    if (config->clockmgr_enabled > 1)  config->clockmgr_enabled = 1;

    /* cpubus_clock: clamp to cpubus_clocks enum (0-8) */
    if (config->cpubus_clock > 8)    config->cpubus_clock = 0;

    /* Regions */
    if (config->umdregion > 3)       config->umdregion = 0;
    if (config->vshregion > 13)      config->vshregion = 0;
    if (config->custom_update > 1)   config->custom_update = 0;

    /* Multi-value fields: clamp to valid range */
    if (config->wpa2 > 3)            config->wpa2 = 0;
    if (config->ssl > 2)             config->ssl = 0;
    if (config->overclock_table > 2) config->overclock_table = 0;
    if (config->overclock_cleanup > 1) config->overclock_cleanup = 0;

    /* Clock profiles: clamp to valid cpubus_clocks enum range (0-8) */
    if (config->clock_profile_vsh > 8)      config->clock_profile_vsh = 0;
    if (config->clock_profile_game > 8)     config->clock_profile_game = 0;
    if (config->clock_profile_homebrew > 8) config->clock_profile_homebrew = 0;
    if (config->clock_profile_pops > 8)     config->clock_profile_pops = 0;

    /* ISO cache: validate reasonable ranges */
    if (config->iso_cache_type > 2)  config->iso_cache_type = 1;
    if (config->iso_cache_num == 0 || config->iso_cache_num > 64) {
        config->iso_cache_num = 8;
    }
    if (config->iso_cache_size_kb == 0 || config->iso_cache_size_kb > 256) {
        config->iso_cache_size_kb = 4;
    }

    /* CPU clock: validate custom values */
    if (config->custom_cpu_clock > 500)  config->custom_cpu_clock = 333;
    if (config->custom_bus_clock > 250)  config->custom_bus_clock = 166;

    /* High memory use: clamp to valid range */
    if (config->high_memory_use > 4) config->high_memory_use = 0;

    /* USB device: 0-5 valid */
    if (config->usbdevice > 5)       config->usbdevice = 0;

    /* Skip logos: 0-3 */
    if (config->skiplogos > 3)       config->skiplogos = 0;

    /* Hide pics: 0-3 */
    if (config->hidepics > 3)        config->hidepics = 0;

    /* USB read-only: 0-2 */
    if (config->usbdevice_rdonly > 2) config->usbdevice_rdonly = 0;

    /* Launcher mode */
    if (config->launcher_mode > 1)   config->launcher_mode = 0;

    /* ISO cache partition: only 2 (user) or 11 (automatic) are valid */
    if (config->iso_cache_partition != 2 && config->iso_cache_partition != 11) {
        config->iso_cache_partition = 2;
    }

    /* Brick protect: boolean */
    if (config->brick_protect > 1)   config->brick_protect = 1;
}

/* ----------------------------------------------------------------
 * Flash Write Guard: hook sceIoOpen to detect flash writes
 * ---------------------------------------------------------------- */
static SceUID flash_guard_sceIoOpen(const char *file, int flags, SceMode mode)
{
    /* Only intercept write operations to flash partitions */
    if (file && (flags & (PSP_O_WRONLY | PSP_O_RDWR | PSP_O_CREAT | PSP_O_TRUNC))) {
        /* Check for flash0:/ writes — the system partition (most dangerous) */
        if (strncmp(file, "flash0:/", 8) == 0) {
            /* Block writes to critical system directories */
            if (strncmp(file, "flash0:/kd/", 11) == 0 ||
                strncmp(file, "flash0:/vsh/", 12) == 0) {
                /* Log the blocked write attempt */
                #ifdef DEBUG
                printk("BrickProtect: BLOCKED flash0 write: %s\n", file);
                #endif
                return SCE_KERNEL_ERROR_NOFILE;
            }
        }
    }

    /* Pass through to original function */
    return orig_sceIoOpen(file, flags, mode);
}

static void installFlashWriteGuard(void)
{
    /* Find sceIoOpen in the IoFileMgr module */
    u32 func_addr = sctrlHENFindFunction("sceIOFileManager", "IoFileMgrForKernel", 0x109F50BC);

    if (func_addr && IS_KERNEL_ADDR(func_addr)) {
        HIJACK_FUNCTION(func_addr, flash_guard_sceIoOpen, orig_sceIoOpen);
        sctrlFlushCache();
    }
}

/* ----------------------------------------------------------------
 * Module Integrity: verify critical files exist and are non-empty
 * ---------------------------------------------------------------- */
static int verifyModuleIntegrity(void)
{
    /* Critical module paths that must exist for the system to function */
    static const char *critical_modules[] = {
        "flash0:/kd/ark_systemctrl.prx",
        "flash0:/kd/ark_vshctrl.prx",
        NULL
    };

    int i;
    SceIoStat stat;

    for (i = 0; critical_modules[i] != NULL; i++) {
        if (sceIoGetstat(critical_modules[i], &stat) < 0) {
            /* Critical module missing */
            return -1;
        }
        if (stat.st_size == 0) {
            /* Critical module is empty / corrupted */
            return -2;
        }
    }

    return 0;
}

/* ----------------------------------------------------------------
 * Lightweight Init: config validation only (runs every boot)
 * ---------------------------------------------------------------- */
void brickProtectValidateOnly(void)
{
    /* Just clamp config fields to safe ranges — no file I/O */
    brickProtectValidateConfig(&se_config);
}

/* ----------------------------------------------------------------
 * Full Init: all protection layers (runs only during flash stage)
 * Called when se_config.custom_update is active.
 * ---------------------------------------------------------------- */
void brickProtectInit(void)
{
    BootCounter bc;
    int counter_valid;

    boot_success_signaled = 0;

    /* Layer 1: Boot watchdog — read and check counter */
    counter_valid = readBootCounter(&bc);

    if (counter_valid == 0 && bc.fail_count >= BRICK_PROTECT_MAX_FAILS) {
        /* Too many consecutive failed boots — force recovery */
        ark_config.recovery = 1;

        /* Try to restore settings from backup */
        brickProtectRestoreSettings();

        /* Reset boot counter so recovery isn't a loop */
        bc.fail_count = 0;
        bc.total_boots++;
        bc.checksum = computeBootCounterChecksum(&bc);
        writeBootCounter(&bc);
        return; /* Recovery mode will handle the rest */
    }

    /* Increment fail counter (will be cleared on success) */
    bc.fail_count++;
    bc.total_boots++;
    bc.checksum = computeBootCounterChecksum(&bc);
    writeBootCounter(&bc);

    /* Layer 2: Settings backup */
    brickProtectBackupSettings();

    /* Layer 3: Config validation */
    brickProtectValidateConfig(&se_config);

    /* Layer 4: Flash write guard */
    installFlashWriteGuard();

    /* Layer 5: Module integrity check */
    if (verifyModuleIntegrity() < 0) {
        /* Critical modules missing — this is dangerous.
         * Force recovery mode on next boot if this boot also fails. */
        bc.fail_count = BRICK_PROTECT_MAX_FAILS - 1;
        bc.checksum = computeBootCounterChecksum(&bc);
        writeBootCounter(&bc);
    }

    /* Boot success is NOT called here — the caller (syspatch.c) is
     * responsible for calling brickProtectBootSuccess() after the
     * system has fully booted and is stable (VSH loaded, etc.). */
}

/* ----------------------------------------------------------------
 * Boot Success: clear the fail counter
 * ---------------------------------------------------------------- */
void brickProtectBootSuccess(void)
{
    BootCounter bc;

    if (boot_success_signaled) return;
    boot_success_signaled = 1;

    if (readBootCounter(&bc) < 0) {
        /* Counter file issues — create fresh */
        memset(&bc, 0, sizeof(BootCounter));
        bc.magic = BOOTCNT_MAGIC;
    }

    bc.fail_count = 0;
    bc.checksum = computeBootCounterChecksum(&bc);
    writeBootCounter(&bc);
}
