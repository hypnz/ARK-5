/*
 * exfat_drv.c — PSP IO driver hooks for exFAT filesystem support
 *
 * Hooks the fatms IO driver function table when an exFAT volume is
 * detected, intercepting all file operations and routing them through
 * the exFAT core (exfat_core.c).
 *
 * Architecture:
 *   - Hooks IoMount to detect exFAT volumes at mount time
 *   - When exFAT is detected, replaces fatms function pointers
 *   - Uses PspIoDrvFileArg->arg for per-fd ExfatFileHandle storage
 *   - Falls through to original fatms for FAT32 volumes
 */

#include <string.h>
#include <pspsdk.h>
#include <pspkernel.h>
#include <pspiofilemgr.h>
#include <pspiofilemgr_kernel.h>
#include "exfat.h"
#include "ark_log.h"
#include "systemctrl.h"
#include "systemctrl_se.h"

/* Global volume context */
static ExfatVolume g_exfat_volume;
static int g_exfat_active = 0;

/* File handle pool (allocated on demand in exfatDriverInit to save P1 BSS) */
static ExfatFileHandle *g_file_handles = NULL;
static SceUID g_handle_mutex = -1;

/* Hooked driver and original function pointers */
static PspIoDrv *g_fatms_drv = NULL;

static int (*orig_IoOpen)(PspIoDrvFileArg *arg, char *file, int flags, SceMode mode) = NULL;
static int (*orig_IoClose)(PspIoDrvFileArg *arg) = NULL;
static int (*orig_IoRead)(PspIoDrvFileArg *arg, char *data, int len) = NULL;
static int (*orig_IoWrite)(PspIoDrvFileArg *arg, const char *data, int len) = NULL;
static SceOff (*orig_IoLseek)(PspIoDrvFileArg *arg, SceOff ofs, int whence) = NULL;
static int (*orig_IoIoctl)(PspIoDrvFileArg *arg, unsigned int cmd, void *indata, int inlen, void *outdata, int outlen) = NULL;
static int (*orig_IoRemove)(PspIoDrvFileArg *arg, const char *name) = NULL;
static int (*orig_IoMkdir)(PspIoDrvFileArg *arg, const char *name, SceMode mode) = NULL;
static int (*orig_IoRmdir)(PspIoDrvFileArg *arg, const char *name) = NULL;
static int (*orig_IoDopen)(PspIoDrvFileArg *arg, const char *dirname) = NULL;
static int (*orig_IoDclose)(PspIoDrvFileArg *arg) = NULL;
static int (*orig_IoDread)(PspIoDrvFileArg *arg, SceIoDirent *dir) = NULL;
static int (*orig_IoGetstat)(PspIoDrvFileArg *arg, const char *file, SceIoStat *stat) = NULL;
static int (*orig_IoChstat)(PspIoDrvFileArg *arg, const char *file, SceIoStat *stat, int bits) = NULL;
static int (*orig_IoRename)(PspIoDrvFileArg *arg, const char *oldname, const char *newname) = NULL;
static int (*orig_IoChdir)(PspIoDrvFileArg *arg, const char *dir) = NULL;
static int (*orig_IoMount)(PspIoDrvFileArg *arg) = NULL;
static int (*orig_IoUmount)(PspIoDrvFileArg *arg) = NULL;
static int (*orig_IoDevctl)(PspIoDrvFileArg *arg, const char *devname, unsigned int cmd, void *indata, int inlen, void *outdata, int outlen) = NULL;
static int (*orig_IoUnk21)(PspIoDrvFileArg *arg) = NULL;


/* ============================================================
 * File handle management
 * ============================================================ */

static ExfatFileHandle *alloc_handle(void)
{
    if (!g_file_handles)
        return NULL;

    if (g_handle_mutex >= 0)
        sceKernelWaitSema(g_handle_mutex, 1, NULL);

    int i;
    for (i = 0; i < EXFAT_MAX_OPEN_FILES; i++) {
        if (!g_file_handles[i].in_use) {
            memset(&g_file_handles[i], 0, sizeof(ExfatFileHandle));
            g_file_handles[i].in_use = 1;
            if (g_handle_mutex >= 0)
                sceKernelSignalSema(g_handle_mutex, 1);
            return &g_file_handles[i];
        }
    }

    if (g_handle_mutex >= 0)
        sceKernelSignalSema(g_handle_mutex, 1);
    return NULL;
}

static void free_handle(ExfatFileHandle *handle)
{
    if (handle) {
        handle->in_use = 0;
    }
}

/* Get the block device driver name for the current platform */
static const char *get_block_drv_name(void)
{
    int model = sceKernelGetModel();
    int boot = sctrlKernelBootFrom();

    if (model == 4 /* PSP Go */ && boot == 0x50) {
        return "eflash0a0f1p";
    }
    return "msstor0p";
}


/* ============================================================
 * Hooked IO functions — exFAT implementations
 * ============================================================ */

static int exfat_IoOpen(PspIoDrvFileArg *arg, char *file, int flags, SceMode mode)
{
    if (!g_exfat_active) {
        return orig_IoOpen ? orig_IoOpen(arg, file, flags, mode) : -1;
    }

    sceKernelWaitSema(g_exfat_volume.mutex, 1, NULL);

    ExfatFileHandle *handle = alloc_handle();
    if (!handle) {
        sceKernelSignalSema(g_exfat_volume.mutex, 1);
        return -1;
    }

    int ret = exfatOpen(&g_exfat_volume, file, flags, handle);
    if (ret < 0) {
        free_handle(handle);
        sceKernelSignalSema(g_exfat_volume.mutex, 1);
        return ret;
    }

    /* Store handle in per-fd arg */
    arg->arg = handle;

    /* Sync PSP's file_pos with handle position (important for O_APPEND) */
    arg->file_pos = (s64)handle->position;

    sceKernelSignalSema(g_exfat_volume.mutex, 1);
    return 0;
}

static int exfat_IoClose(PspIoDrvFileArg *arg)
{
    if (!g_exfat_active) {
        return orig_IoClose ? orig_IoClose(arg) : -1;
    }

    ExfatFileHandle *handle = (ExfatFileHandle *)arg->arg;
    if (!handle) return -1;

    sceKernelWaitSema(g_exfat_volume.mutex, 1, NULL);

    exfatClose(&g_exfat_volume, handle);
    free_handle(handle);
    arg->arg = NULL;

    sceKernelSignalSema(g_exfat_volume.mutex, 1);
    return 0;
}

static int exfat_IoRead(PspIoDrvFileArg *arg, char *data, int len)
{
    if (!g_exfat_active) {
        return orig_IoRead ? orig_IoRead(arg, data, len) : -1;
    }

    ExfatFileHandle *handle = (ExfatFileHandle *)arg->arg;
    if (!handle) return -1;

    sceKernelWaitSema(g_exfat_volume.mutex, 1, NULL);

    int ret = exfatRead(&g_exfat_volume, handle, data, len);

    /* Update the file_pos in the driver arg for consistency */
    arg->file_pos = handle->position;

    sceKernelSignalSema(g_exfat_volume.mutex, 1);
    return ret;
}

static int exfat_IoWrite(PspIoDrvFileArg *arg, const char *data, int len)
{
    if (!g_exfat_active) {
        return orig_IoWrite ? orig_IoWrite(arg, data, len) : -1;
    }

    ExfatFileHandle *handle = (ExfatFileHandle *)arg->arg;
    if (!handle) return -1;

    sceKernelWaitSema(g_exfat_volume.mutex, 1, NULL);

    int ret = exfatWrite(&g_exfat_volume, handle, data, len);
    arg->file_pos = handle->position;

    sceKernelSignalSema(g_exfat_volume.mutex, 1);
    return ret;
}

static SceOff exfat_IoLseek(PspIoDrvFileArg *arg, SceOff ofs, int whence)
{
    if (!g_exfat_active) {
        return orig_IoLseek ? orig_IoLseek(arg, ofs, whence) : -1;
    }

    ExfatFileHandle *handle = (ExfatFileHandle *)arg->arg;
    if (!handle) return -1;

    sceKernelWaitSema(g_exfat_volume.mutex, 1, NULL);

    SceOff ret = exfatSeek(&g_exfat_volume, handle, ofs, whence);
    if (ret >= 0) {
        arg->file_pos = ret;
    }

    sceKernelSignalSema(g_exfat_volume.mutex, 1);
    return ret;
}

static int exfat_IoIoctl(PspIoDrvFileArg *arg, unsigned int cmd,
                          void *indata, int inlen, void *outdata, int outlen)
{
    if (!g_exfat_active) {
        return orig_IoIoctl ? orig_IoIoctl(arg, cmd, indata, inlen, outdata, outlen) : -1;
    }

    /* Handle common ioctl commands */
    switch (cmd) {
        case 0x02415821: /* Get sector size */
            if (outdata && outlen >= 4) {
                *(u32 *)outdata = g_exfat_volume.bytes_per_sector;
                return 0;
            }
            break;
    }

    return 0x80020325; /* SCE_KERNEL_ERROR_UNSUP */
}

static int exfat_IoRemove(PspIoDrvFileArg *arg, const char *name)
{
    if (!g_exfat_active) {
        return orig_IoRemove ? orig_IoRemove(arg, name) : -1;
    }

    sceKernelWaitSema(g_exfat_volume.mutex, 1, NULL);
    int ret = exfatRemove(&g_exfat_volume, name);
    sceKernelSignalSema(g_exfat_volume.mutex, 1);
    return ret;
}

static int exfat_IoMkdir(PspIoDrvFileArg *arg, const char *name, SceMode mode)
{
    if (!g_exfat_active) {
        return orig_IoMkdir ? orig_IoMkdir(arg, name, mode) : -1;
    }

    sceKernelWaitSema(g_exfat_volume.mutex, 1, NULL);
    int ret = exfatMkdir(&g_exfat_volume, name);
    sceKernelSignalSema(g_exfat_volume.mutex, 1);
    return ret;
}

static int exfat_IoRmdir(PspIoDrvFileArg *arg, const char *name)
{
    if (!g_exfat_active) {
        return orig_IoRmdir ? orig_IoRmdir(arg, name) : -1;
    }

    sceKernelWaitSema(g_exfat_volume.mutex, 1, NULL);
    int ret = exfatRmdir(&g_exfat_volume, name);
    sceKernelSignalSema(g_exfat_volume.mutex, 1);
    return ret;
}

static int exfat_IoDopen(PspIoDrvFileArg *arg, const char *dirname)
{
    if (!g_exfat_active) {
        return orig_IoDopen ? orig_IoDopen(arg, dirname) : -1;
    }

    sceKernelWaitSema(g_exfat_volume.mutex, 1, NULL);

    ExfatFileHandle *handle = alloc_handle();
    if (!handle) {
        sceKernelSignalSema(g_exfat_volume.mutex, 1);
        return -1;
    }

    int ret = exfatDopen(&g_exfat_volume, dirname, handle);
    if (ret < 0) {
        free_handle(handle);
        sceKernelSignalSema(g_exfat_volume.mutex, 1);
        return ret;
    }

    arg->arg = handle;

    sceKernelSignalSema(g_exfat_volume.mutex, 1);
    return 0;
}

static int exfat_IoDclose(PspIoDrvFileArg *arg)
{
    if (!g_exfat_active) {
        return orig_IoDclose ? orig_IoDclose(arg) : -1;
    }

    ExfatFileHandle *handle = (ExfatFileHandle *)arg->arg;
    if (!handle) return -1;

    /* Mutex around close+free to prevent handle reuse race */
    if (g_handle_mutex >= 0)
        sceKernelWaitSema(g_handle_mutex, 1, NULL);

    exfatClose(&g_exfat_volume, handle);
    free_handle(handle);
    arg->arg = NULL;

    if (g_handle_mutex >= 0)
        sceKernelSignalSema(g_handle_mutex, 1);

    return 0;
}

static int exfat_IoDread(PspIoDrvFileArg *arg, SceIoDirent *dir)
{
    if (!g_exfat_active) {
        return orig_IoDread ? orig_IoDread(arg, dir) : -1;
    }

    ExfatFileHandle *handle = (ExfatFileHandle *)arg->arg;
    if (!handle) return -1;

    sceKernelWaitSema(g_exfat_volume.mutex, 1, NULL);

    int ret = exfatDread(&g_exfat_volume, handle, dir);

    sceKernelSignalSema(g_exfat_volume.mutex, 1);
    return ret;
}

static int exfat_IoGetstat(PspIoDrvFileArg *arg, const char *file, SceIoStat *stat)
{
    if (!g_exfat_active) {
        return orig_IoGetstat ? orig_IoGetstat(arg, file, stat) : -1;
    }

    sceKernelWaitSema(g_exfat_volume.mutex, 1, NULL);

    int ret = exfatGetstat(&g_exfat_volume, file, stat);

    sceKernelSignalSema(g_exfat_volume.mutex, 1);
    return ret;
}

static int exfat_IoChstat(PspIoDrvFileArg *arg, const char *file, SceIoStat *stat, int bits)
{
    if (!g_exfat_active) {
        return orig_IoChstat ? orig_IoChstat(arg, file, stat, bits) : -1;
    }

    /* Not supported on exFAT for now */
    return 0x80020325;
}

static int exfat_IoRename(PspIoDrvFileArg *arg, const char *oldname, const char *newname)
{
    if (!g_exfat_active) {
        return orig_IoRename ? orig_IoRename(arg, oldname, newname) : -1;
    }

    sceKernelWaitSema(g_exfat_volume.mutex, 1, NULL);
    int ret = exfatRename(&g_exfat_volume, oldname, newname);
    sceKernelSignalSema(g_exfat_volume.mutex, 1);
    return ret;
}

static int exfat_IoChdir(PspIoDrvFileArg *arg, const char *dir)
{
    if (!g_exfat_active) {
        return orig_IoChdir ? orig_IoChdir(arg, dir) : -1;
    }

    /* PSP filesystem doesn't really use chdir — just validate path exists */
    SceIoStat stat;
    sceKernelWaitSema(g_exfat_volume.mutex, 1, NULL);
    int ret = exfatGetstat(&g_exfat_volume, dir, &stat);
    sceKernelSignalSema(g_exfat_volume.mutex, 1);

    if (ret < 0) return ret;
    if (!(stat.st_mode & FIO_S_IFDIR)) return -1;
    return 0;
}

/*
 * IoMount hook — the critical detection point.
 * When fatms mounts, we check if the volume is exFAT.
 * If so, we activate our exFAT driver.
 */
static int exfat_IoMount(PspIoDrvFileArg *arg)
{
    /* Always call the original mount first */
    int ret = 0;

    /* Try to detect exFAT BEFORE the original mount.
     * The original fatms mount will fail on exFAT anyway,
     * so we detect and handle it ourselves. */
    const char *blk_drv = get_block_drv_name();

    if (exfatDetectVolume(blk_drv)) {
        /* If already mounted, unmount first to avoid resource leak */
        if (g_exfat_active) {
            exfatUnmount(&g_exfat_volume);
            g_exfat_active = 0;
        }
        /* exFAT volume detected — mount it ourselves */
        ret = exfatMount(&g_exfat_volume, blk_drv);
        if (ret == 0) {
            g_exfat_active = 1;
            sctrlArkLog("EXFAT", "mounted exFAT volume");
            return 0; /* Success — skip original mount */
        }
        sctrlArkLogHex("EXFAT", "mount_fail", (u32)ret);
        /* Fall through to original on failure */
    }

    /* Not exFAT or exFAT mount failed — use original fatms */
    if (orig_IoMount) {
        ret = orig_IoMount(arg);
    }
    return ret;
}

static int exfat_IoUmount(PspIoDrvFileArg *arg)
{
    if (g_exfat_active) {
        /* Invalidate all open file handles to prevent use-after-free */
        if (g_file_handles) {
            memset(g_file_handles, 0, sizeof(ExfatFileHandle) * EXFAT_MAX_OPEN_FILES);
        }
        exfatUnmount(&g_exfat_volume);
        g_exfat_active = 0;
        sctrlArkLog("EXFAT", "unmounted exFAT volume");
        return 0;
    }

    return orig_IoUmount ? orig_IoUmount(arg) : 0;
}

/*
 * DeviceSize struct used by devctl 0x02425818
 */
typedef struct {
    u32 maxClusters;
    u32 freeClusters;
    u32 maxSectors;
    u32 sectorSize;
    u32 sectorCount;
} DeviceSize;

static int exfat_IoDevctl(PspIoDrvFileArg *arg, const char *devname,
                           unsigned int cmd, void *indata, int inlen,
                           void *outdata, int outlen)
{
    if (!g_exfat_active) {
        return orig_IoDevctl ? orig_IoDevctl(arg, devname, cmd, indata, inlen, outdata, outlen) : -1;
    }

    switch (cmd) {
        case 0x02425818: /* Get device size */
            if (outdata && outlen >= (int)sizeof(DeviceSize)) {
                DeviceSize *ds = (DeviceSize *)outdata;
                ds->maxClusters = g_exfat_volume.cluster_count;
                /* Can't easily get free clusters without scanning bitmap */
                ds->freeClusters = g_exfat_volume.cluster_count / 2; /* estimate */
                ds->maxSectors = g_exfat_volume.cluster_count << g_exfat_volume.sectors_per_cluster_shift;
                ds->sectorSize = g_exfat_volume.bytes_per_sector;
                ds->sectorCount = g_exfat_volume.sectors_per_cluster;
                return 0;
            }
            break;

        case 0x0240D81E: /* Check if formatted */
            return 0; /* Yes, formatted */

        case 0x02425823: /* Get cluster size */
            if (outdata && outlen >= 4) {
                *(u32 *)outdata = g_exfat_volume.bytes_per_cluster;
                return 0;
            }
            break;
    }

    /* Unknown command → unsupported */
    return 0x80020325; /* SCE_KERNEL_ERROR_UNSUP */
}

static int exfat_IoUnk21(PspIoDrvFileArg *arg)
{
    if (!g_exfat_active) {
        return orig_IoUnk21 ? orig_IoUnk21(arg) : 0;
    }
    return 0;
}


/* ============================================================
 * Driver initialization
 * ============================================================ */

/*
 * Hook the fatms driver's function table.
 * Called when fatms registers (or at boot if already registered).
 */
static void hook_fatms_functions(PspIoDrv *drv)
{
    if (!drv || !drv->funcs) return;

    g_fatms_drv = drv;

    /* Save all original function pointers */
    orig_IoOpen    = drv->funcs->IoOpen;
    orig_IoClose   = drv->funcs->IoClose;
    orig_IoRead    = drv->funcs->IoRead;
    orig_IoWrite   = drv->funcs->IoWrite;
    orig_IoLseek   = drv->funcs->IoLseek;
    orig_IoIoctl   = drv->funcs->IoIoctl;
    orig_IoRemove  = drv->funcs->IoRemove;
    orig_IoMkdir   = drv->funcs->IoMkdir;
    orig_IoRmdir   = drv->funcs->IoRmdir;
    orig_IoDopen   = drv->funcs->IoDopen;
    orig_IoDclose  = drv->funcs->IoDclose;
    orig_IoDread   = drv->funcs->IoDread;
    orig_IoGetstat = drv->funcs->IoGetstat;
    orig_IoChstat  = drv->funcs->IoChstat;
    orig_IoRename  = drv->funcs->IoRename;
    orig_IoChdir   = drv->funcs->IoChdir;
    orig_IoMount   = drv->funcs->IoMount;
    orig_IoUmount  = drv->funcs->IoUmount;
    orig_IoDevctl  = drv->funcs->IoDevctl;
    orig_IoUnk21   = drv->funcs->IoUnk21;

    /* Replace with our hooks */
    drv->funcs->IoOpen    = exfat_IoOpen;
    drv->funcs->IoClose   = exfat_IoClose;
    drv->funcs->IoRead    = exfat_IoRead;
    drv->funcs->IoWrite   = exfat_IoWrite;
    drv->funcs->IoLseek   = exfat_IoLseek;
    drv->funcs->IoIoctl   = exfat_IoIoctl;
    drv->funcs->IoRemove  = exfat_IoRemove;
    drv->funcs->IoMkdir   = exfat_IoMkdir;
    drv->funcs->IoRmdir   = exfat_IoRmdir;
    drv->funcs->IoDopen   = exfat_IoDopen;
    drv->funcs->IoDclose  = exfat_IoDclose;
    drv->funcs->IoDread   = exfat_IoDread;
    drv->funcs->IoGetstat = exfat_IoGetstat;
    drv->funcs->IoChstat  = exfat_IoChstat;
    drv->funcs->IoRename  = exfat_IoRename;
    drv->funcs->IoChdir   = exfat_IoChdir;
    drv->funcs->IoMount   = exfat_IoMount;
    drv->funcs->IoUmount  = exfat_IoUmount;
    drv->funcs->IoDevctl  = exfat_IoDevctl;
    if (drv->funcs->IoUnk21) drv->funcs->IoUnk21 = exfat_IoUnk21;
}

/*
 * Unhook fatms — restore original function pointers.
 */
static void unhook_fatms_functions(void)
{
    if (!g_fatms_drv || !g_fatms_drv->funcs) return;

    if (orig_IoOpen)    g_fatms_drv->funcs->IoOpen    = orig_IoOpen;
    if (orig_IoClose)   g_fatms_drv->funcs->IoClose   = orig_IoClose;
    if (orig_IoRead)    g_fatms_drv->funcs->IoRead    = orig_IoRead;
    if (orig_IoWrite)   g_fatms_drv->funcs->IoWrite   = orig_IoWrite;
    if (orig_IoLseek)   g_fatms_drv->funcs->IoLseek   = orig_IoLseek;
    if (orig_IoIoctl)   g_fatms_drv->funcs->IoIoctl   = orig_IoIoctl;
    if (orig_IoRemove)  g_fatms_drv->funcs->IoRemove  = orig_IoRemove;
    if (orig_IoMkdir)   g_fatms_drv->funcs->IoMkdir   = orig_IoMkdir;
    if (orig_IoRmdir)   g_fatms_drv->funcs->IoRmdir   = orig_IoRmdir;
    if (orig_IoDopen)   g_fatms_drv->funcs->IoDopen   = orig_IoDopen;
    if (orig_IoDclose)  g_fatms_drv->funcs->IoDclose  = orig_IoDclose;
    if (orig_IoDread)   g_fatms_drv->funcs->IoDread   = orig_IoDread;
    if (orig_IoGetstat) g_fatms_drv->funcs->IoGetstat = orig_IoGetstat;
    if (orig_IoChstat)  g_fatms_drv->funcs->IoChstat  = orig_IoChstat;
    if (orig_IoRename)  g_fatms_drv->funcs->IoRename  = orig_IoRename;
    if (orig_IoChdir)   g_fatms_drv->funcs->IoChdir   = orig_IoChdir;
    if (orig_IoMount)   g_fatms_drv->funcs->IoMount   = orig_IoMount;
    if (orig_IoUmount)  g_fatms_drv->funcs->IoUmount  = orig_IoUmount;
    if (orig_IoDevctl)  g_fatms_drv->funcs->IoDevctl  = orig_IoDevctl;
    if (orig_IoUnk21)   g_fatms_drv->funcs->IoUnk21   = orig_IoUnk21;

    g_fatms_drv = NULL;
}

/*
 * Initialize the exFAT driver subsystem.
 * Called during ARK-5 boot from syspatch.
 * Finds and hooks the fatms driver.
 */
int exfatDriverInit(void)
{
    /* Idempotent: already hooked */
    if (g_fatms_drv != NULL) {
        /* If not yet active, try probing the block device now */
        if (!g_exfat_active) {
            const char *blk_drv = get_block_drv_name();
            if (exfatDetectVolume(blk_drv) && exfatMount(&g_exfat_volume, blk_drv) == 0) {
                g_exfat_active = 1;
            }
        }
        return 0;
    }

    /* Allocate file handle pool on demand */
    if (!g_file_handles) {
        g_file_handles = (ExfatFileHandle *)oe_malloc(sizeof(ExfatFileHandle) * EXFAT_MAX_OPEN_FILES);
        if (!g_file_handles)
            return -1;
    }

    /* Initialize file handle pool */
    memset(g_file_handles, 0, sizeof(ExfatFileHandle) * EXFAT_MAX_OPEN_FILES);
    memset(&g_exfat_volume, 0, sizeof(g_exfat_volume));
    g_exfat_active = 0;

    /* Create handle allocation mutex */
    if (g_handle_mutex < 0)
        g_handle_mutex = sceKernelCreateSema("ExfatHdl", 0, 1, 1, NULL);

    /* Find the fatms driver */
    PspIoDrv *fatms = sctrlHENFindDriver("fatms");
    if (!fatms) {
        return 0;
    }

    /* Hook fatms function table */
    hook_fatms_functions(fatms);

    /* If system is already booted, probe exFAT immediately
     * in case fatms already ran IoMount before we hooked it.
     * Never probe synchronously during early sceMSFAT_Driver startup. */
    if (sctrlHENIsSystemBooted()) {
        const char *blk_drv = get_block_drv_name();
        if (exfatDetectVolume(blk_drv) && exfatMount(&g_exfat_volume, blk_drv) == 0) {
            g_exfat_active = 1;
        }
    }

    return 0;
}

/*
 * Check if exFAT driver is currently active.
 */
int exfatIsActive(void)
{
    return g_exfat_active;
}
