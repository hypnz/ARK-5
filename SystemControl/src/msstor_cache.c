/*
 * This file is part of PRO CFW.

 * PRO CFW is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.

 * PRO CFW is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with PRO CFW. If not, see <http://www.gnu.org/licenses/ .
 */

#include <stdio.h>
#include <string.h>
#include <pspsdk.h>
#include <pspsysmem_kernel.h>
#include <pspkernel.h>
#include <psputilsforkernel.h>
#include <pspsysevent.h>
#include <pspiofilemgr.h>

#include <cfwmacros.h>
#include <systemctrl.h>
#include <systemctrl_ark.h>
#include "ark_log.h"


// Original Function Pointer
int (* msstorRead)(PspIoDrvFileArg * arg, char * data, int len) = NULL;
int (* msstorWrite)(PspIoDrvFileArg * arg, const char * data, int len) = NULL;
SceOff (* msstorLseek)(PspIoDrvFileArg * arg, SceOff ofs, int whence) = NULL;
int(* msstorOpen)(PspIoDrvFileArg *arg, char *file, int flags, SceMode mode) = NULL;
static int (* msstorClose)(PspIoDrvFileArg *arg) = NULL;

// LRU Cache Configuration
// 4 entries balances hit rate vs. per-entry read-ahead size:
//   4KB total -> 4 x 1KB,  8KB -> 4 x 2KB,  16KB -> 4 x 4KB
#define MSCACHE_NUM_ENTRIES 4

// Cache Structure
struct MsCache
{
    char * buf;
    int bufSize;
    SceOff pos;                 // -1 = invalid
    unsigned int age;           // LRU counter — higher = more recently used (unsigned to avoid UB on wrap)
    PspIoDrvFileArg * owner;    // which file descriptor this entry belongs to
};

// Multi-Entry Cache Array
static struct MsCache g_caches[MSCACHE_NUM_ENTRIES];
static PspIoDrv* hooked_drv = NULL;
static SceUID cache_mem = -1;
static SceUID g_cache_sema = -1;

// Total Cache Size (external linkage, checked by init guard)
int g_cacheSize = 0;

// Per-Entry Buffer Size (read-ahead chunk per cache slot)
static int g_entrySize = 0;

// Global LRU Age Counter — monotonically increasing (unsigned: wraps to 0, not UB)
static unsigned int g_lruCounter = 0;

static inline void cacheLock(void)
{
    if (g_cache_sema >= 0)
        sceKernelWaitSema(g_cache_sema, 1, NULL);
}

static inline void cacheUnlock(void)
{
    if (g_cache_sema >= 0)
        sceKernelSignalSema(g_cache_sema, 1);
}

// Check Range Overlapping
static inline int isCacheWithinRange(SceOff pos, SceOff start, int len)
{
    // In Range
    if(pos >= start && pos < start + len) return 1;

    // Out of Range
    return 0;
}

// Get Hit Cache — scan all entries, return first hit, update LRU age
// Only returns entries that belong to the same file descriptor (owner)
static struct MsCache * getHitCache(PspIoDrvFileArg * arg, SceOff pos, int len)
{
    int i;
    for(i = 0; i < MSCACHE_NUM_ENTRIES; i++)
    {
        // Valid Position and same file descriptor
        if(g_caches[i].pos != -1 && g_caches[i].owner == arg)
        {
            // In Range — both start and end of request must be within cached region
            if(isCacheWithinRange(pos, g_caches[i].pos, g_caches[i].bufSize) &&
               isCacheWithinRange(pos + len - 1, g_caches[i].pos, g_caches[i].bufSize))
            {
                // Update LRU age — this entry was just accessed
                g_caches[i].age = ++g_lruCounter;

                // Return Cache Reference
                return &g_caches[i];
            }
        }
    }

    // No Hit
    return NULL;
}

// Get LRU Cache Entry — return the entry with the lowest age for eviction
static struct MsCache * getLRUCache(void)
{
    struct MsCache * lru = &g_caches[0];
    int i;

    for(i = 1; i < MSCACHE_NUM_ENTRIES; i++)
    {
        // Invalid entries are preferred for eviction (free slots)
        if(g_caches[i].pos == -1)
        {
            return &g_caches[i];
        }

        // Otherwise pick the entry with the lowest age
        if(g_caches[i].age < lru->age)
        {
            lru = &g_caches[i];
        }
    }

    // Also check if first entry is invalid (skipped by loop starting at 1)
    if(lru->pos != -1 && g_caches[0].pos == -1)
    {
        return &g_caches[0];
    }

    return lru;
}

// Disable Cache Entry
static void disableCache(struct MsCache * cache)
{
    cache->pos = -1;
    cache->bufSize = 0;
    cache->owner = NULL;
}

// Disable All Cache Entries
static void disableAllCaches(void)
{
    int i;
    for(i = 0; i < MSCACHE_NUM_ENTRIES; i++)
    {
        disableCache(&g_caches[i]);
    }
}

// Disable Cache Entries owned by a specific file descriptor
static void disableCachesForOwner(PspIoDrvFileArg * arg)
{
    int i;
    for(i = 0; i < MSCACHE_NUM_ENTRIES; i++)
    {
        if(g_caches[i].owner == arg)
        {
            disableCache(&g_caches[i]);
        }
    }
}

// sceIoRead Hook — thread-safe multi-entry LRU read cache
static int msstorReadCache(PspIoDrvFileArg * arg, char * data, int len)
{
    int result = 0;
    int read_len = 0;

    // Validate len — negative len would cause memcpy overflow (size_t cast)
    if(len <= 0) return 0;

    cacheLock();

    // Get Position in File
    SceOff pos = msstorLseek(arg, 0, PSP_SEEK_CUR);
    if (pos < 0)
    {
        // Non-seekable or error: bypass cache completely
        cacheUnlock();
        return msstorRead(arg, data, len);
    }

    // Get Hit Cache — includes file identity check via owner
    struct MsCache * cache = getHitCache(arg, pos, len);

    // Found Cached Portion of File
    if(cache != NULL)
    {
        // Calculate Buffered File Content Size
        read_len = MIN(len, cache->pos + cache->bufSize - pos);

        // Copy Buffered Data
        memcpy(data, cache->buf + pos - cache->pos, read_len);

        // Set Result
        result = read_len;

        // Move Position in File
        msstorLseek(arg, pos + result, PSP_SEEK_SET);
    }
    // No Cache available
    else
    {
        // Requested Length fits into a single cache entry
        if(len <= g_entrySize && g_entrySize > 0)
        {
            // Pick the LRU entry for eviction
            cache = getLRUCache();

            // Disable it before reuse
            disableCache(cache);

            // Read Data — read-ahead fills the entire entry buffer
            result = msstorRead(arg, cache->buf, g_entrySize);

            // Read Success
            if(result > 0)
            {
                // Save Cache Buffer Size — cap at entry capacity for safety
                read_len = MIN(result, g_entrySize);
                // Only give the Caller the Data he wants
                result = MIN(len, read_len);

                // Copy Data into output
                memcpy(data, cache->buf, result);

                // Copy File Position into Cache
                cache->pos = pos;

                // Copy Cache Buffer Size into Cache
                cache->bufSize = read_len;

                // Set file identity
                cache->owner = arg;

                // Update LRU age
                cache->age = ++g_lruCounter;

                // Forward seek to expected position
                msstorLseek(arg, pos + result, PSP_SEEK_SET);
            }
            else if (len < g_entrySize)
            {
                // Read-ahead may have crossed partition end; retry exact length
                msstorLseek(arg, pos, PSP_SEEK_SET);
                result = msstorRead(arg, data, len);
            }
        }
        // Too big to fit in one cache entry...
        else
        {
            // Forward Call — bypass cache entirely
            result = msstorRead(arg, data, len);
        }
    }

    cacheUnlock();
    return result;
}

// sceIoWrite Hook — invalidate all entries to guarantee FAT/file coherency on copies
static int msstorWriteCache(PspIoDrvFileArg * arg, const char * data, int len)
{
    cacheLock();
    disableAllCaches();
    int res = msstorWrite(arg, data, len);
    cacheUnlock();
    return res;
}

// sceIoOpen Hook — new file descriptor, invalidate all entries
static int msstorOpenCache(PspIoDrvFileArg * arg, char * file, int flags, SceMode mode)
{
    cacheLock();
    disableAllCaches();
    int res = msstorOpen(arg, file, flags, mode);
    cacheUnlock();
    return res;
}

// sceIoClose Hook — drop entries owned by closed fd to prevent stale reuse
static int msstorCloseCache(PspIoDrvFileArg * arg)
{
    cacheLock();
    disableCachesForOwner(arg);
    int res = msstorClose(arg);
    cacheUnlock();
    return res;
}

static int (*msstorIoIoctl)(PspIoDrvFileArg *arg, unsigned int cmd, void *indata, int inlen, void *outdata, int outlen);
static int msstorIoIoctlCache(PspIoDrvFileArg *arg, unsigned int cmd, void *indata, int inlen, void *outdata, int outlen)
{
    disableAllCaches();
    return msstorIoIoctl(arg, cmd, indata, inlen, outdata, outlen);
}

static int (*msstorIoRemove)(PspIoDrvFileArg *arg, const char *name);
static int msstorIoRemoveCache(PspIoDrvFileArg *arg, const char *name)
{
    disableAllCaches();
    return msstorIoRemove(arg, name);
}

static int (*msstorIoMkdir)(PspIoDrvFileArg *arg, const char *name, SceMode mode);
static int msstorIoMkdirCache(PspIoDrvFileArg *arg, const char *name, SceMode mode)
{
    disableAllCaches();
    return msstorIoMkdir(arg, name, mode);
}

static int (*msstorIoRmdir)(PspIoDrvFileArg *arg, const char *name);
static int msstorIoRmdirCache(PspIoDrvFileArg *arg, const char *name)
{
    disableAllCaches();
    return msstorIoRmdir(arg, name);
}

static int (*msstorIoDopen)(PspIoDrvFileArg *arg, const char *dirname);
static int msstorIoDopenCache(PspIoDrvFileArg *arg, const char *dirname)
{
    disableAllCaches();
    return msstorIoDopen(arg, dirname);
}

static int (*msstorIoDclose)(PspIoDrvFileArg *arg);
static int msstorIoDcloseCache(PspIoDrvFileArg *arg)
{
    disableAllCaches();
    return msstorIoDclose(arg);
}

static int (*msstorIoDread)(PspIoDrvFileArg *arg, SceIoDirent *dir);
static int msstorIoDreadCache(PspIoDrvFileArg *arg, SceIoDirent *dir)
{
    disableAllCaches();
    return msstorIoDread(arg, dir);
}

static int (*msstorIoGetstat)(PspIoDrvFileArg *arg, const char *file, SceIoStat *stat);
static int msstorIoGetstatCache(PspIoDrvFileArg *arg, const char *file, SceIoStat *stat)
{
    disableAllCaches();
    return msstorIoGetstat(arg, file, stat);
}

static int (*msstorIoChstat)(PspIoDrvFileArg *arg, const char *file, SceIoStat *stat, int bits);
static int msstorIoChstatCache(PspIoDrvFileArg *arg, const char *file, SceIoStat *stat, int bits)
{
    disableAllCaches();
    return msstorIoChstat(arg, file, stat, bits);
}

static int (*msstorIoRename)(PspIoDrvFileArg *arg, const char *oldname, const char *newname);
static int msstorIoRenameCache(PspIoDrvFileArg *arg, const char *oldname, const char *newname)
{
    disableAllCaches();
    return msstorIoRename(arg, oldname, newname);
}

static int (*msstorIoChdir)(PspIoDrvFileArg *arg, const char *dir);
static int msstorIoChdirCache(PspIoDrvFileArg *arg, const char *dir)
{
    disableAllCaches();
    return msstorIoChdir(arg, dir);
}

static int (*msstorIoMount)(PspIoDrvFileArg *arg);
static int msstorIoMountCache(PspIoDrvFileArg *arg)
{
    disableAllCaches();
    return msstorIoMount(arg);
}

static int (*msstorIoUmount)(PspIoDrvFileArg *arg);
static int msstorIoUmountCache(PspIoDrvFileArg *arg)
{
    disableAllCaches();
    return msstorIoUmount(arg);
}

static int (*msstorIoDevctl)(PspIoDrvFileArg *arg, const char *devname, unsigned int cmd, void *indata, int inlen, void *outdata, int outlen);
static int msstorIoDevctlCache(PspIoDrvFileArg *arg, const char *devname, unsigned int cmd, void *indata, int inlen, void *outdata, int outlen)
{
    disableAllCaches();
    return msstorIoDevctl(arg, devname, cmd, indata, inlen, outdata, outlen);
}

static int (*msstorIoUnk21)(PspIoDrvFileArg *arg);
static int msstorIoUnk21Cache(PspIoDrvFileArg *arg)
{
    disableAllCaches();
    return msstorIoUnk21(arg);
}

// Initialize "ms" Driver Cache — Multi-Entry LRU
int sctrlMsCacheInit(const char* driver, int cache_size)
{

    if (driver == NULL){
        // Invalidate all entries FIRST — prevents use-after-free window
        cacheLock();
        disableAllCaches();

        if (hooked_drv){
            // Unhook Driver Functions
            hooked_drv->funcs->IoRead = msstorRead;
            hooked_drv->funcs->IoWrite = msstorWrite;
            hooked_drv->funcs->IoOpen= msstorOpen;
            if (msstorClose) hooked_drv->funcs->IoClose = msstorClose;
            hooked_drv->funcs->IoIoctl = msstorIoIoctl;
            hooked_drv->funcs->IoRemove = msstorIoRemove;
            hooked_drv->funcs->IoMkdir = msstorIoMkdir;
            hooked_drv->funcs->IoRmdir = msstorIoRmdir;
            hooked_drv->funcs->IoDopen = msstorIoDopen;
            hooked_drv->funcs->IoDclose = msstorIoDclose;
            hooked_drv->funcs->IoDread = msstorIoDread;
            hooked_drv->funcs->IoGetstat = msstorIoGetstat;
            hooked_drv->funcs->IoChstat = msstorIoChstat;
            hooked_drv->funcs->IoRename = msstorIoRename;
            hooked_drv->funcs->IoChdir = msstorIoChdir;
            hooked_drv->funcs->IoMount = msstorIoMount;
            hooked_drv->funcs->IoUmount = msstorIoUmount;
            hooked_drv->funcs->IoDevctl = msstorIoDevctl;
            hooked_drv->funcs->IoUnk21 = msstorIoUnk21;
            hooked_drv = NULL;
        }
        if (cache_mem >= 0) {
            sceKernelFreePartitionMemory(cache_mem);
            cache_mem = -1;
        }
        // Clear all entry buffer pointers
        {
            int i;
            for(i = 0; i < MSCACHE_NUM_ENTRIES; i++)
            {
                g_caches[i].buf = NULL;
                g_caches[i].bufSize = 0;
                g_caches[i].pos = -1;
                g_caches[i].owner = NULL;
            }
        }
        // Reset all saved function pointers — prevents stale pointer use on double cleanup
        msstorRead = NULL;
        msstorWrite = NULL;
        msstorLseek = NULL;
        msstorOpen = NULL;
        msstorClose = NULL;
        msstorIoIoctl = NULL;
        msstorIoRemove = NULL;
        msstorIoMkdir = NULL;
        msstorIoRmdir = NULL;
        msstorIoDopen = NULL;
        msstorIoDclose = NULL;
        msstorIoDread = NULL;
        msstorIoGetstat = NULL;
        msstorIoChstat = NULL;
        msstorIoRename = NULL;
        msstorIoChdir = NULL;
        msstorIoMount = NULL;
        msstorIoUmount = NULL;
        msstorIoDevctl = NULL;
        msstorIoUnk21 = NULL;
        g_cacheSize = 0;
        g_entrySize = 0;
        cacheUnlock();
        if (g_cache_sema >= 0) {
            sceKernelDeleteSema(g_cache_sema);
            g_cache_sema = -1;
        }
        sctrlArkLog("MSCACHE", "disabled");
        return 0;
    }

    if (g_cacheSize > 0) return 0; // cache already on
    if (sceKernelInitKeyConfig() == PSP_INIT_KEYCONFIG_POPS) return 0; // not needed on POPS

    // Find Driver
    PspIoDrv * pdrv = sctrlHENFindDriver(driver);

    // Driver unavailable
    if(pdrv == NULL) return -1;

    // Create mutex semaphore for thread-safe cache access
    if (g_cache_sema < 0) {
        g_cache_sema = sceKernelCreateSema("MsCacheSema", 0, 1, 1, NULL);
    }

    // Allocate Memory — same total size, subdivided across entries
    // Add 64 bytes for alignment padding
    SceUID memid = sceKernelAllocPartitionMemory(1, "MsStorCache", PSP_SMEM_High, cache_size + 64, NULL);

    // Allocation failed — don't corrupt cache_mem with error code
    if(memid < 0) {
        sctrlArkLogHex("MSCACHE", "alloc_fail", (u32)memid);
        return -3;
    }

    cache_mem = memid;

    // Get Memory Pointer
    char * raw_buf = sceKernelGetBlockHeadAddr(memid);

    // Couldn't fetch Pointer — free the allocation to prevent leak
    if(raw_buf == NULL)
    {
        sceKernelFreePartitionMemory(memid);
        cache_mem = -1;
        return -4;
    }

    // Align Buffer to 64 Byte
    char * aligned_buf = (char *)(((unsigned int)raw_buf & (~(64-1))) + 64);

    // Set Cache Sizes
    g_cacheSize = cache_size;
    g_entrySize = cache_size / MSCACHE_NUM_ENTRIES;
    g_lruCounter = 0;

    // Initialize all cache entries — subdivide buffer equally
    {
        int i;
        for(i = 0; i < MSCACHE_NUM_ENTRIES; i++)
        {
            g_caches[i].buf = aligned_buf + (i * g_entrySize);
            g_caches[i].bufSize = 0;
            g_caches[i].pos = -1;
            g_caches[i].age = 0;
            g_caches[i].owner = NULL;
        }
    }

    // Fetch Driver Functions
    hooked_drv = pdrv;
    msstorRead = pdrv->funcs->IoRead;
    msstorWrite = pdrv->funcs->IoWrite;
    msstorLseek = pdrv->funcs->IoLseek;
    msstorOpen = pdrv->funcs->IoOpen;
    msstorClose = pdrv->funcs->IoClose;
    msstorIoIoctl = pdrv->funcs->IoIoctl;
    msstorIoRemove = pdrv->funcs->IoRemove;
    msstorIoMkdir = pdrv->funcs->IoMkdir;
    msstorIoRmdir = pdrv->funcs->IoRmdir;
    msstorIoDopen = pdrv->funcs->IoDopen;
    msstorIoDclose = pdrv->funcs->IoDclose;
    msstorIoDread = pdrv->funcs->IoDread;
    msstorIoGetstat = pdrv->funcs->IoGetstat;
    msstorIoChstat = pdrv->funcs->IoChstat;
    msstorIoRename = pdrv->funcs->IoRename;
    msstorIoChdir = pdrv->funcs->IoChdir;
    msstorIoMount = pdrv->funcs->IoMount;
    msstorIoUmount = pdrv->funcs->IoUmount;
    msstorIoDevctl = pdrv->funcs->IoDevctl;
    msstorIoUnk21 = pdrv->funcs->IoUnk21;

    // Hook Driver Functions
    // Read and Write hooks require msstorLseek — without it, the cache
    // cannot determine file position and would dereference NULL
    if (msstorRead && msstorLseek) pdrv->funcs->IoRead = msstorReadCache;
    if (msstorWrite) pdrv->funcs->IoWrite = msstorWriteCache;
    if (msstorOpen) pdrv->funcs->IoOpen= msstorOpenCache;
    if (msstorClose) pdrv->funcs->IoClose = msstorCloseCache;
    if (msstorIoIoctl) pdrv->funcs->IoIoctl = msstorIoIoctlCache;
    if (msstorIoRemove) pdrv->funcs->IoRemove = msstorIoRemoveCache;
    if (msstorIoMkdir) pdrv->funcs->IoMkdir = msstorIoMkdirCache;
    if (msstorIoRmdir) pdrv->funcs->IoRmdir = msstorIoRmdirCache;
    if (msstorIoDopen) pdrv->funcs->IoDopen = msstorIoDopenCache;
    if (msstorIoDclose) pdrv->funcs->IoDclose = msstorIoDcloseCache;
    if (msstorIoDread) pdrv->funcs->IoDread = msstorIoDreadCache;
    if (msstorIoGetstat) pdrv->funcs->IoGetstat = msstorIoGetstatCache;
    if (msstorIoChstat) pdrv->funcs->IoChstat = msstorIoChstatCache;
    if (msstorIoRename) pdrv->funcs->IoRename = msstorIoRenameCache;
    if (msstorIoChdir) pdrv->funcs->IoChdir = msstorIoChdirCache;
    if (msstorIoMount) pdrv->funcs->IoMount = msstorIoMountCache;
    if (msstorIoUmount) pdrv->funcs->IoUmount = msstorIoUmountCache;
    if (msstorIoDevctl) pdrv->funcs->IoDevctl = msstorIoDevctlCache;
    if (msstorIoUnk21) pdrv->funcs->IoUnk21 = msstorIoUnk21Cache;

    sctrlArkLogHex("MSCACHE", "init_bytes", (u32)cache_size);

    // Return Success
    return 0;
}

// For PSPLink Debugging & USB cache invalidation
// call @SystemControl:SystemCtrlPrivate,0x657301D9@
void msstorCacheDisable(void)
{
    cacheLock();
    disableAllCaches();
    cacheUnlock();
}
