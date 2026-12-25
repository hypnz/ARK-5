/*
 * exfat_core.c — exFAT filesystem core logic for ARK-5
 *
 * Implements VBR parsing, FAT chain traversal, directory tree walking,
 * cluster-level I/O, and file read/write operations.
 *
 * Block device access goes through the msstor driver (found via
 * sctrlHENFindDriver) for raw sector reads/writes.
 */

#include <string.h>
#include <pspsdk.h>
#include <pspkernel.h>
#include <pspiofilemgr.h>
#include <pspiofilemgr_kernel.h>
#include "exfat.h"
#include "systemctrl.h"
#include "systemctrl_se.h"

/* Forward declarations for internal helpers */
static int read_sector(ExfatVolume *vol, u32 sector, void *buf);
static int write_sector(ExfatVolume *vol, u32 sector, const void *buf);
static int read_sectors(ExfatVolume *vol, u32 sector, u32 count, void *buf);
static int write_sectors(ExfatVolume *vol, u32 sector, u32 count, const void *buf);
static u32 cluster_to_sector(ExfatVolume *vol, u32 cluster);
static int read_cluster(ExfatVolume *vol, u32 cluster, u32 offset, void *buf, u32 len);
static u32 fat_lookup(ExfatVolume *vol, u32 cluster);
static u32 follow_chain(ExfatVolume *vol, u32 start, u32 count);
static int find_in_directory(ExfatVolume *vol, u32 dir_cluster, int contiguous,
                             const char *name, ExfatFileEntry *out_file,
                             ExfatStreamEntry *out_stream);
static int resolve_path(ExfatVolume *vol, const char *path,
                        ExfatFileEntry *out_file, ExfatStreamEntry *out_stream);
static void exfat_ts_to_psp(u32 ts, ScePspDateTime *psp_dt);
static int utf16_to_ascii(const u16 *src, int src_len, char *dst, int dst_size);
static int ascii_to_utf16(const char *src, u16 *dst, int dst_size);
static int name_compare_ci(const char *a, const u16 *b_utf16, int b_len);

/* Block device I/O function pointers — resolved at mount time */
static int (*blk_open)(PspIoDrvFileArg *arg, char *file, int flags, SceMode mode) = NULL;
static int (*blk_close)(PspIoDrvFileArg *arg) = NULL;
static int (*blk_read)(PspIoDrvFileArg *arg, char *data, int len) = NULL;
static int (*blk_write)(PspIoDrvFileArg *arg, const char *data, int len) = NULL;
static SceOff (*blk_lseek)(PspIoDrvFileArg *arg, SceOff ofs, int whence) = NULL;

/* Fake PspIoDrvFileArg for block device calls */
static PspIoDrvFileArg blk_file_arg;


/* ============================================================
 * Block device I/O
 * ============================================================ */

/*
 * Initialize block device access via the msstor driver.
 * Returns 0 on success, <0 on error.
 */
static int init_block_device(ExfatVolume *vol, const char *drv_name)
{
    /* Find the block device driver */
    PspIoDrv *drv = sctrlHENFindDriver(drv_name);
    if (!drv || !drv->funcs) return -1;

    vol->block_drv = drv;

    /* Save function pointers */
    blk_open  = drv->funcs->IoOpen;
    blk_close = drv->funcs->IoClose;
    blk_read  = drv->funcs->IoRead;
    blk_write = drv->funcs->IoWrite;
    blk_lseek = drv->funcs->IoLseek;

    if (!blk_read || !blk_lseek) return -2;

    /* Set up fake file arg for block device calls */
    memset(&blk_file_arg, 0, sizeof(blk_file_arg));
    memset(&vol->block_drv_arg, 0, sizeof(vol->block_drv_arg));
    vol->block_drv_arg.drv = drv;
    blk_file_arg.drv = &vol->block_drv_arg;

    /* Open the block device */
    if (blk_open) {
        int ret = blk_open(&blk_file_arg, "", PSP_O_RDWR, 0);
        if (ret < 0) {
            /* Try read-only */
            ret = blk_open(&blk_file_arg, "", PSP_O_RDONLY, 0);
            if (ret < 0) return -3;
        }
    }

    return 0;
}

/*
 * Read a single sector from the block device.
 * Uses the sector cache when possible.
 */
static int read_sector(ExfatVolume *vol, u32 sector, void *buf)
{
    /* Check sector cache first */
    if (vol->sector_buf && vol->cached_sector == sector) {
        memcpy(buf, vol->sector_buf, vol->bytes_per_sector);
        return 0;
    }

    /* Seek to sector */
    SceOff target = (SceOff)sector * vol->bytes_per_sector;
    SceOff pos = blk_lseek(&blk_file_arg, target, PSP_SEEK_SET);
    if (pos != target) return -1;

    /* Read sector */
    int ret = blk_read(&blk_file_arg, (char *)buf, vol->bytes_per_sector);
    if (ret != (int)vol->bytes_per_sector) return -2;

    /* Update cache */
    if (vol->sector_buf) {
        memcpy(vol->sector_buf, buf, vol->bytes_per_sector);
        vol->cached_sector = sector;
    }

    return 0;
}

/*
 * Read multiple contiguous sectors.
 */
static int read_sectors(ExfatVolume *vol, u32 sector, u32 count, void *buf)
{
    SceOff target = (SceOff)sector * vol->bytes_per_sector;
    SceOff pos = blk_lseek(&blk_file_arg, target, PSP_SEEK_SET);
    if (pos != target) return -1;

    int total = (int)(count * vol->bytes_per_sector);
    int ret = blk_read(&blk_file_arg, (char *)buf, total);
    if (ret != total) return -2;

    return 0;
}

/*
 * Write a single sector.
 */
static int write_sector(ExfatVolume *vol, u32 sector, const void *buf)
{
    if (!blk_write) return -1;

    SceOff target = (SceOff)sector * vol->bytes_per_sector;
    SceOff pos = blk_lseek(&blk_file_arg, target, PSP_SEEK_SET);
    if (pos != target) return -2;

    int ret = blk_write(&blk_file_arg, (const char *)buf, vol->bytes_per_sector);
    if (ret != (int)vol->bytes_per_sector) return -3;

    /* Invalidate cache for this sector */
    if (vol->sector_buf && vol->cached_sector == sector) {
        vol->cached_sector = 0xFFFFFFFF;
    }

    return 0;
}

/*
 * Write multiple contiguous sectors.
 */
static int write_sectors(ExfatVolume *vol, u32 sector, u32 count, const void *buf)
{
    if (!blk_write) return -1;

    SceOff target = (SceOff)sector * vol->bytes_per_sector;
    SceOff pos = blk_lseek(&blk_file_arg, target, PSP_SEEK_SET);
    if (pos != target) return -2;

    int total = (int)(count * vol->bytes_per_sector);
    int ret = blk_write(&blk_file_arg, (const char *)buf, total);
    if (ret != total) return -3;

    /* Invalidate cache */
    if (vol->sector_buf) {
        vol->cached_sector = 0xFFFFFFFF;
    }

    return 0;
}


/* ============================================================
 * Cluster / FAT operations
 * ============================================================ */

/*
 * Convert a cluster number to its absolute sector number.
 */
static u32 cluster_to_sector(ExfatVolume *vol, u32 cluster)
{
    return vol->cluster_heap_offset +
           ((cluster - EXFAT_FIRST_DATA_CLUSTER) << vol->sectors_per_cluster_shift);
}

/*
 * Read data from a cluster at a given byte offset.
 * Reads up to 'len' bytes starting at 'offset' within the cluster.
 * Returns bytes read, or <0 on error.
 */
static int read_cluster(ExfatVolume *vol, u32 cluster, u32 offset, void *buf, u32 len)
{
    if (cluster < EXFAT_FIRST_DATA_CLUSTER) return -1;
    if (cluster - EXFAT_FIRST_DATA_CLUSTER >= vol->cluster_count) return -1;

    /* Clamp to cluster boundary */
    if (offset >= vol->bytes_per_cluster) return 0;
    if (offset + len > vol->bytes_per_cluster) {
        len = vol->bytes_per_cluster - offset;
    }

    /* Calculate sector and offset within sector */
    u32 sector_in_cluster = offset / vol->bytes_per_sector;
    u32 offset_in_sector = offset % vol->bytes_per_sector;
    u32 base_sector = cluster_to_sector(vol, cluster);
    u32 bytes_read = 0;

    while (bytes_read < len) {
        u32 cur_sector = base_sector + sector_in_cluster;
        u32 to_read = vol->bytes_per_sector - offset_in_sector;
        if (to_read > len - bytes_read) to_read = len - bytes_read;

        /* For full-sector aligned reads, go directly to output buffer */
        if (offset_in_sector == 0 && to_read == vol->bytes_per_sector) {
            if (read_sector(vol, cur_sector, (u8 *)buf + bytes_read) < 0) return -2;
        } else {
            /* Partial sector — read into sector buffer, copy out */
            u8 tmp[EXFAT_SECTOR_SIZE];
            if (read_sector(vol, cur_sector, tmp) < 0) return -2;
            memcpy((u8 *)buf + bytes_read, tmp + offset_in_sector, to_read);
        }

        bytes_read += to_read;
        sector_in_cluster++;
        offset_in_sector = 0;
    }

    return (int)bytes_read;
}

/*
 * Look up the next cluster in the FAT chain.
 * Returns next cluster number, EXFAT_CLUSTER_END, or EXFAT_CLUSTER_BAD.
 */
static u32 fat_lookup(ExfatVolume *vol, u32 cluster)
{
    if (cluster < EXFAT_FIRST_DATA_CLUSTER) return EXFAT_CLUSTER_BAD;
    if (cluster - EXFAT_FIRST_DATA_CLUSTER >= vol->cluster_count) return EXFAT_CLUSTER_BAD;

    /* Each FAT entry is 4 bytes. Calculate which sector of the FAT contains this entry */
    u32 entries_per_sector = vol->bytes_per_sector / 4;
    u32 fat_sector_idx = cluster / entries_per_sector;
    u32 fat_entry_idx = cluster % entries_per_sector;
    u32 abs_sector = vol->fat_offset + fat_sector_idx;

    /* Use FAT cache */
    if (vol->fat_cache && vol->fat_cache_sector == abs_sector) {
        return vol->fat_cache[fat_entry_idx];
    }

    /* Read the FAT sector */
    u8 sector_buf[EXFAT_SECTOR_SIZE];
    if (read_sector(vol, abs_sector, sector_buf) < 0) {
        return EXFAT_CLUSTER_BAD;
    }

    /* Update FAT cache */
    if (vol->fat_cache) {
        memcpy(vol->fat_cache, sector_buf, vol->bytes_per_sector);
        vol->fat_cache_sector = abs_sector;
    }

    u32 *entries = (u32 *)sector_buf;
    return entries[fat_entry_idx];
}

/*
 * Follow a cluster chain 'count' clusters forward from 'start'.
 * Returns the cluster number after following 'count' links.
 * For contiguous files, just adds count to start.
 */
static u32 follow_chain(ExfatVolume *vol, u32 start, u32 count)
{
    u32 cluster = start;
    u32 safety = 0;

    while (count > 0 && cluster >= EXFAT_FIRST_DATA_CLUSTER &&
           cluster != EXFAT_CLUSTER_END && cluster != EXFAT_CLUSTER_BAD) {
        cluster = fat_lookup(vol, cluster);
        count--;
        if (++safety > EXFAT_MAX_CHAIN_LEN) return EXFAT_CLUSTER_BAD;
    }

    return cluster;
}


/* ============================================================
 * String utilities
 * ============================================================ */

/*
 * Case-insensitive comparison of ASCII string with UTF-16LE string.
 * Returns 0 if equal (case-insensitive).
 */
static int name_compare_ci(const char *a, const u16 *b_utf16, int b_len)
{
    int i;
    for (i = 0; i < b_len && a[i] != '\0'; i++) {
        char ca = a[i];
        u16 cb = b_utf16[i];

        /* Simple ASCII case folding */
        if (ca >= 'a' && ca <= 'z') ca -= 32;
        if (cb >= 'a' && cb <= 'z') cb -= 32;

        /* Only handle BMP ASCII range for PSP paths */
        if (cb > 0x7F) {
            /* Non-ASCII — just compare raw */
            if ((u16)ca != cb) return 1;
        } else {
            if (ca != (char)cb) return 1;
        }
    }

    /* Lengths must match */
    if (a[i] != '\0' || i != b_len) return 1;

    return 0;
}

/*
 * Convert UTF-16LE filename to ASCII (lossy for non-ASCII chars).
 * Returns number of characters written (not counting NUL).
 */
static int utf16_to_ascii(const u16 *src, int src_len, char *dst, int dst_size)
{
    int i;
    int out = 0;

    for (i = 0; i < src_len && out < dst_size - 1; i++) {
        u16 ch = src[i];
        if (ch == 0) break;
        if (ch <= 0x7F) {
            dst[out++] = (char)ch;
        } else {
            dst[out++] = '_'; /* Replace non-ASCII with underscore */
        }
    }
    dst[out] = '\0';
    return out;
}

/*
 * Convert ASCII string to UTF-16LE.
 * Returns number of UTF-16 characters written.
 */
static int ascii_to_utf16(const char *src, u16 *dst, int dst_size)
{
    int i;
    for (i = 0; src[i] && i < dst_size - 1; i++) {
        dst[i] = (u16)(unsigned char)src[i];
    }
    dst[i] = 0;
    return i;
}


/* ============================================================
 * Timestamp conversion
 * ============================================================ */

/*
 * Convert exFAT timestamp to PSP ScePspDateTime.
 */
static void exfat_ts_to_psp(u32 ts, ScePspDateTime *psp_dt)
{
    if (!psp_dt) return;

    memset(psp_dt, 0, sizeof(*psp_dt));
    psp_dt->year = EXFAT_TS_YEAR(ts) + 1980;
    psp_dt->month = EXFAT_TS_MONTH(ts);
    psp_dt->day = EXFAT_TS_DAY(ts);
    psp_dt->hour = EXFAT_TS_HOUR(ts);
    psp_dt->minute = EXFAT_TS_MINUTE(ts);
    psp_dt->second = EXFAT_TS_SECOND(ts);
    psp_dt->microsecond = 0;
}


/* ============================================================
 * Directory operations
 * ============================================================ */

/*
 * Parse a file entry set from a directory.
 * Reads the File (0x85) + Stream (0xC0) + Name (0xC1) entry set.
 * Builds the full filename into name_out.
 *
 * @param vol          Mounted volume
 * @param cluster      Current directory cluster
 * @param offset       Byte offset within cluster chain (updated on return)
 * @param contiguous   Whether directory data is contiguous
 * @param file_out     Output: File directory entry
 * @param stream_out   Output: Stream extension entry
 * @param name_out     Output: filename in ASCII
 * @param name_size    Size of name_out buffer
 * @return 1 if entry read, 0 if end of directory, <0 on error
 */
static int read_dir_entry_set(ExfatVolume *vol, u32 start_cluster,
                               u64 *offset, int contiguous,
                               ExfatFileEntry *file_out,
                               ExfatStreamEntry *stream_out,
                               char *name_out, int name_size)
{
    ExfatDirEntryRaw raw;
    u32 cluster = start_cluster;
    u64 pos = *offset;
    u32 chain_depth = 0;

    /* Advance cluster chain to reach the right position */
    if (!contiguous) {
        u32 clusters_to_skip = (u32)(pos / vol->bytes_per_cluster);
        u32 i;
        for (i = 0; i < clusters_to_skip; i++) {
            cluster = fat_lookup(vol, cluster);
            if (cluster == EXFAT_CLUSTER_END || cluster == EXFAT_CLUSTER_BAD) return 0;
            if (++chain_depth > EXFAT_MAX_CHAIN_LEN) return -1;
        }
        pos -= (u64)clusters_to_skip * vol->bytes_per_cluster;
    }

    /* Scan for next File entry (0x85) */
    for (;;) {
        u32 offset_in_cluster;

        if (contiguous) {
            /* For contiguous dir, calculate cluster directly */
            u32 abs_cluster_idx = (u32)(*offset / vol->bytes_per_cluster);
            cluster = start_cluster + abs_cluster_idx;
            offset_in_cluster = (u32)(*offset % vol->bytes_per_cluster);
        } else {
            offset_in_cluster = (u32)(pos % vol->bytes_per_cluster);
        }

        /* Read the raw entry */
        int ret = read_cluster(vol, cluster, offset_in_cluster, &raw, sizeof(raw));
        if (ret < (int)sizeof(raw)) return -2;

        *offset += sizeof(raw);
        pos += sizeof(raw);

        /* End of directory? */
        if (raw.entry_type == EXFAT_ENTRY_EOD) return 0;

        /* Skip unused/deleted entries */
        if ((raw.entry_type & 0x80) == 0) {
            /* Deleted or unused entry — advance to next cluster if needed */
            if (!contiguous && pos >= vol->bytes_per_cluster) {
                cluster = fat_lookup(vol, cluster);
                if (cluster == EXFAT_CLUSTER_END || cluster == EXFAT_CLUSTER_BAD) return 0;
                pos -= vol->bytes_per_cluster;
                if (++chain_depth > EXFAT_MAX_CHAIN_LEN) return -1;
            }
            continue;
        }

        /* Is this a File entry? */
        if (raw.entry_type == EXFAT_ENTRY_FILE) {
            memcpy(file_out, &raw, sizeof(*file_out));
            break;
        }

        /* Skip other entry types (bitmap, upcase, label) */
        if (!contiguous && pos >= vol->bytes_per_cluster) {
            cluster = fat_lookup(vol, cluster);
            if (cluster == EXFAT_CLUSTER_END || cluster == EXFAT_CLUSTER_BAD) return 0;
            pos -= vol->bytes_per_cluster;
            if (++chain_depth > EXFAT_MAX_CHAIN_LEN) return -1;
        }
    }

    /* Now read secondary entries: Stream + Name(s) */
    int secondary = file_out->secondary_count;
    if (secondary < 1) return -3; /* must have at least Stream entry */

    int got_stream = 0;
    int name_offset = 0;
    u16 name_utf16[EXFAT_MAX_NAME_LEN + 1];
    int name_utf16_len = 0;

    int s;
    for (s = 0; s < secondary; s++) {
        u32 offset_in_cluster;

        if (!contiguous && pos >= vol->bytes_per_cluster) {
            cluster = fat_lookup(vol, cluster);
            if (cluster == EXFAT_CLUSTER_END || cluster == EXFAT_CLUSTER_BAD) return -4;
            pos -= vol->bytes_per_cluster;
            if (++chain_depth > EXFAT_MAX_CHAIN_LEN) return -1;
        }

        if (contiguous) {
            u32 abs_cluster_idx = (u32)(*offset / vol->bytes_per_cluster);
            cluster = start_cluster + abs_cluster_idx;
            offset_in_cluster = (u32)(*offset % vol->bytes_per_cluster);
        } else {
            offset_in_cluster = (u32)(pos % vol->bytes_per_cluster);
        }

        int ret = read_cluster(vol, cluster, offset_in_cluster, &raw, sizeof(raw));
        if (ret < (int)sizeof(raw)) return -5;

        *offset += sizeof(raw);
        pos += sizeof(raw);

        if (raw.entry_type == EXFAT_ENTRY_STREAM && !got_stream) {
            memcpy(stream_out, &raw, sizeof(*stream_out));
            got_stream = 1;
            name_utf16_len = stream_out->name_length;
            if (name_utf16_len > EXFAT_MAX_NAME_LEN)
                name_utf16_len = EXFAT_MAX_NAME_LEN;
        } else if (raw.entry_type == EXFAT_ENTRY_NAME) {
            ExfatNameEntry *ne = (ExfatNameEntry *)&raw;
            int chars_to_copy = name_utf16_len - name_offset;
            if (chars_to_copy > 15) chars_to_copy = 15;
            if (chars_to_copy > 0 && name_offset + chars_to_copy <= EXFAT_MAX_NAME_LEN) {
                memcpy(&name_utf16[name_offset], ne->file_name, chars_to_copy * sizeof(u16));
                name_offset += chars_to_copy;
            }
        }
    }

    if (!got_stream) return -6;

    /* Convert filename to ASCII */
    if (name_offset > 0) {
        name_utf16[name_offset] = 0;
        utf16_to_ascii(name_utf16, name_offset, name_out, name_size);
    } else {
        name_out[0] = '\0';
    }

    return 1;
}

/*
 * Find a named entry within a directory.
 * @param vol          Mounted volume
 * @param dir_cluster  First cluster of the directory
 * @param name         Name to search for (ASCII, case-insensitive)
 * @param out_file     Output: File directory entry
 * @param out_stream   Output: Stream extension entry
 * @return 0 if found, <0 if not found or error
 */
static int find_in_directory(ExfatVolume *vol, u32 dir_cluster, int contiguous,
                             const char *name, ExfatFileEntry *out_file,
                             ExfatStreamEntry *out_stream)
{
    u64 offset = 0;
    char entry_name[256];
    ExfatFileEntry file_entry;
    ExfatStreamEntry stream_entry;

    for (;;) {
        int ret = read_dir_entry_set(vol, dir_cluster, &offset, contiguous,
                                     &file_entry, &stream_entry,
                                     entry_name, sizeof(entry_name));
        if (ret == 0) return -1; /* end of directory, not found */
        if (ret < 0) return ret; /* error */

        /* Compare names (case-insensitive) */
        /* Use direct ASCII comparison since we converted to ASCII */
        int i;
        int match = 1;
        for (i = 0; ; i++) {
            char ca = name[i];
            char cb = entry_name[i];
            if (ca >= 'a' && ca <= 'z') ca -= 32;
            if (cb >= 'a' && cb <= 'z') cb -= 32;
            if (ca != cb) { match = 0; break; }
            if (ca == '\0') break;
        }

        if (match) {
            *out_file = file_entry;
            *out_stream = stream_entry;
            return 0;
        }
    }
}

/*
 * Resolve a full path to its file/stream entries.
 * Path components separated by '/' or '\'.
 * Leading '/' is optional.
 */
static int resolve_path(ExfatVolume *vol, const char *path,
                        ExfatFileEntry *out_file, ExfatStreamEntry *out_stream)
{
    u32 dir_cluster = vol->root_dir_cluster;
    int dir_contig = 0; /* root directory uses FAT chain, never contiguous */
    char component[256];

    /* Skip leading separator */
    while (*path == '/' || *path == '\\') path++;

    /* Empty path = root directory */
    if (*path == '\0') {
        /* Synthesize a root dir entry */
        memset(out_file, 0, sizeof(*out_file));
        out_file->entry_type = EXFAT_ENTRY_FILE;
        out_file->file_attributes = EXFAT_ATTR_DIRECTORY;

        memset(out_stream, 0, sizeof(*out_stream));
        out_stream->entry_type = EXFAT_ENTRY_STREAM;
        out_stream->first_cluster = vol->root_dir_cluster;
        return 0;
    }

    while (*path) {
        /* Extract next component */
        int len = 0;
        while (*path && *path != '/' && *path != '\\' && len < 255) {
            component[len++] = *path++;
        }
        component[len] = '\0';

        /* Skip separator */
        while (*path == '/' || *path == '\\') path++;

        /* Look up this component */
        int ret = find_in_directory(vol, dir_cluster, dir_contig, component, out_file, out_stream);
        if (ret < 0) return ret;

        /* If more path remains, this must be a directory */
        if (*path) {
            if (!(out_file->file_attributes & EXFAT_ATTR_DIRECTORY)) {
                return -1; /* not a directory */
            }
            dir_cluster = out_stream->first_cluster;
            dir_contig = (out_stream->general_flags & EXFAT_FLAG_CONTIGUOUS) ? 1 : 0;
            if (dir_cluster < EXFAT_FIRST_DATA_CLUSTER) return -2;
        }
    }

    return 0;
}


/* ============================================================
 * Public API
 * ============================================================ */

/*
 * Detect if volume is exFAT by reading sector 0.
 */
int exfatDetectVolume(const char *drv_name)
{
    PspIoDrv *drv = sctrlHENFindDriver(drv_name);
    if (!drv || !drv->funcs || !drv->funcs->IoRead || !drv->funcs->IoLseek)
        return 0;

    /* Temporarily set up block access */
    PspIoDrvFileArg tmp_arg;
    PspIoDrvArg tmp_drv_arg;
    memset(&tmp_arg, 0, sizeof(tmp_arg));
    memset(&tmp_drv_arg, 0, sizeof(tmp_drv_arg));
    tmp_drv_arg.drv = drv;
    tmp_arg.drv = &tmp_drv_arg;

    if (drv->funcs->IoOpen) {
        int ret = drv->funcs->IoOpen(&tmp_arg, "", PSP_O_RDONLY, 0);
        if (ret < 0) return 0;
    }

    /* Seek to start */
    drv->funcs->IoLseek(&tmp_arg, 0, PSP_SEEK_SET);

    /* Read first sector */
    u8 sector[EXFAT_SECTOR_SIZE];
    int ret = drv->funcs->IoRead(&tmp_arg, (char *)sector, EXFAT_SECTOR_SIZE);

    if (drv->funcs->IoClose) drv->funcs->IoClose(&tmp_arg);

    if (ret != EXFAT_SECTOR_SIZE) return 0;

    /* Check exFAT signature */
    ExfatVBR *vbr = (ExfatVBR *)sector;
    if (memcmp(vbr->fs_name, "EXFAT   ", 8) == 0 &&
        vbr->boot_signature == 0xAA55) {
        return 1;
    }

    return 0;
}

/*
 * Mount an exFAT volume.
 */
int exfatMount(ExfatVolume *vol, const char *drv_name)
{
    int ret;

    memset(vol, 0, sizeof(*vol));
    vol->cached_sector = 0xFFFFFFFF;
    vol->fat_cache_sector = 0xFFFFFFFF;
    vol->sector_buf_memid = -1;
    vol->fat_cache_memid = -1;
    vol->block_fd = -1;

    /* Initialize block device access */
    ret = init_block_device(vol, drv_name);
    if (ret < 0) return ret;

    /* Temporarily use stack buffer for VBR read */
    vol->bytes_per_sector = EXFAT_SECTOR_SIZE;

    /* Read the VBR */
    u8 vbr_buf[EXFAT_SECTOR_SIZE];
    ret = read_sector(vol, 0, vbr_buf);
    if (ret < 0) { ret = -10; goto fail_cleanup; }

    ExfatVBR *vbr = (ExfatVBR *)vbr_buf;

    /* Validate exFAT signature */
    if (memcmp(vbr->fs_name, "EXFAT   ", 8) != 0) { ret = -11; goto fail_cleanup; }
    if (vbr->boot_signature != 0xAA55) { ret = -12; goto fail_cleanup; }

    /* Validate sector size — Memory Stick is always 512 bytes.
     * Reject other sizes to avoid stack buffer overflows in functions that
     * use EXFAT_SECTOR_SIZE (512) for stack buffers. */
    if (vbr->bytes_per_sector_shift != 9) { ret = -13; goto fail_cleanup; }

    /* Validate sectors_per_cluster_shift (spec: sector_shift + cluster_shift <= 25) */
    if (vbr->sectors_per_cluster_shift > 25 - vbr->bytes_per_sector_shift) { ret = -19; goto fail_cleanup; }

    /* Parse geometry */
    vol->bytes_per_sector_shift = vbr->bytes_per_sector_shift;
    vol->sectors_per_cluster_shift = vbr->sectors_per_cluster_shift;
    vol->bytes_per_sector = 1U << vbr->bytes_per_sector_shift;
    vol->sectors_per_cluster = 1U << vbr->sectors_per_cluster_shift;
    vol->bytes_per_cluster = vol->bytes_per_sector * vol->sectors_per_cluster;
    vol->cluster_heap_offset = vbr->cluster_heap_offset;
    vol->cluster_count = vbr->cluster_count;
    vol->fat_offset = vbr->fat_offset;
    vol->fat_length = vbr->fat_length;
    vol->root_dir_cluster = vbr->root_dir_cluster;

    /* Validate key fields */
    if (vol->cluster_count == 0) { ret = -14; goto fail_cleanup; }
    if (vol->root_dir_cluster < EXFAT_FIRST_DATA_CLUSTER) { ret = -15; goto fail_cleanup; }
    if (vol->fat_offset == 0) { ret = -16; goto fail_cleanup; }
    if (vol->cluster_heap_offset == 0) { ret = -17; goto fail_cleanup; }

    /* Allocate sector cache buffer */
    vol->sector_buf_memid = sceKernelAllocPartitionMemory(1, "ExfatSectorBuf",
                                PSP_SMEM_High, vol->bytes_per_sector + 64, NULL);
    if (vol->sector_buf_memid >= 0) {
        u8 *raw = (u8 *)sceKernelGetBlockHeadAddr(vol->sector_buf_memid);
        if (raw) {
            vol->sector_buf = (u8 *)(((unsigned int)raw & (~63)) + 64);
        } else {
            sceKernelFreePartitionMemory(vol->sector_buf_memid);
            vol->sector_buf_memid = -1;
        }
    }

    /* Allocate FAT cache (one sector of FAT entries) */
    vol->fat_cache_memid = sceKernelAllocPartitionMemory(1, "ExfatFATCache",
                               PSP_SMEM_High, vol->bytes_per_sector + 64, NULL);
    if (vol->fat_cache_memid >= 0) {
        u8 *raw = (u8 *)sceKernelGetBlockHeadAddr(vol->fat_cache_memid);
        if (raw) {
            vol->fat_cache = (u32 *)(((unsigned int)raw & (~63)) + 64);
        } else {
            sceKernelFreePartitionMemory(vol->fat_cache_memid);
            vol->fat_cache_memid = -1;
        }
    }

    /* Create mutex for thread safety */
    vol->mutex = sceKernelCreateSema("ExfatMtx", 0, 1, 1, NULL);
    if (vol->mutex < 0) {
        exfatUnmount(vol);
        return -18;
    }

    vol->mounted = 1;
    return 0;

fail_cleanup:
    exfatUnmount(vol);
    return ret;
}

/*
 * Unmount the volume and free all resources.
 */
void exfatUnmount(ExfatVolume *vol)
{
    if (!vol) return;

    vol->mounted = 0;

    /* Close block device */
    if (blk_close) {
        blk_close(&blk_file_arg);
    }
    blk_open = NULL;
    blk_close = NULL;
    blk_read = NULL;
    blk_write = NULL;
    blk_lseek = NULL;

    /* Free sector cache */
    if (vol->sector_buf_memid >= 0) {
        sceKernelFreePartitionMemory(vol->sector_buf_memid);
        vol->sector_buf_memid = -1;
        vol->sector_buf = NULL;
    }

    /* Free FAT cache */
    if (vol->fat_cache_memid >= 0) {
        sceKernelFreePartitionMemory(vol->fat_cache_memid);
        vol->fat_cache_memid = -1;
        vol->fat_cache = NULL;
    }

    /* Delete mutex */
    if (vol->mutex >= 0) {
        sceKernelDeleteSema(vol->mutex);
        vol->mutex = -1;
    }
}

/*
 * Write zeroed data_length and valid_data_length to the on-disk Stream
 * Extension entry for the file at the given directory cluster + name.
 * Used by O_TRUNC to persist the truncation.  Caller must hold vol->mutex.
 */
static int truncate_stream_on_disk(ExfatVolume *vol, u32 dir_cluster,
                                    const char *name)
{
    u64 offset = 0;
    ExfatDirEntryRaw raw;
    char entry_name[256];

    if (!blk_write) return -1;

    for (;;) {
        u32 clusters_skip = (u32)(offset / vol->bytes_per_cluster);
        u32 cur = dir_cluster;
        u32 i;
        for (i = 0; i < clusters_skip; i++) {
            cur = fat_lookup(vol, cur);
            if (cur == EXFAT_CLUSTER_END || cur == EXFAT_CLUSTER_BAD) return -1;
        }
        u32 off_in_cluster = (u32)(offset % vol->bytes_per_cluster);
        int ret = read_cluster(vol, cur, off_in_cluster, &raw, sizeof(raw));
        if (ret < (int)sizeof(raw)) return -2;
        offset += sizeof(raw);

        if (raw.entry_type == EXFAT_ENTRY_EOD) return -1;
        if ((raw.entry_type & 0x80) == 0) continue;
        if (raw.entry_type != EXFAT_ENTRY_FILE) continue;

        /* Found a File entry — read its Stream + Name entries to check name */
        ExfatFileEntry *fe = (ExfatFileEntry *)&raw;
        int secondary = fe->secondary_count;
        if (secondary < 1) continue;

        u64 stream_offset = offset; /* position of the Stream entry */
        int got_stream = 0;
        u16 name_utf16[EXFAT_MAX_NAME_LEN + 1];
        int name_len = 0, name_off = 0;
        int s;

        for (s = 0; s < secondary; s++) {
            clusters_skip = (u32)(offset / vol->bytes_per_cluster);
            cur = dir_cluster;
            for (i = 0; i < clusters_skip; i++) {
                cur = fat_lookup(vol, cur);
                if (cur == EXFAT_CLUSTER_END || cur == EXFAT_CLUSTER_BAD) return -1;
            }
            off_in_cluster = (u32)(offset % vol->bytes_per_cluster);
            ret = read_cluster(vol, cur, off_in_cluster, &raw, sizeof(raw));
            if (ret < (int)sizeof(raw)) return -2;

            if (s == 0) stream_offset = offset; /* remember stream position */
            offset += sizeof(raw);

            if (raw.entry_type == EXFAT_ENTRY_STREAM && !got_stream) {
                ExfatStreamEntry *se = (ExfatStreamEntry *)&raw;
                got_stream = 1;
                name_len = se->name_length;
                if (name_len > EXFAT_MAX_NAME_LEN) name_len = EXFAT_MAX_NAME_LEN;
            } else if (raw.entry_type == EXFAT_ENTRY_NAME) {
                ExfatNameEntry *ne = (ExfatNameEntry *)&raw;
                int chars = name_len - name_off;
                if (chars > 15) chars = 15;
                if (chars > 0) {
                    memcpy(&name_utf16[name_off], ne->file_name, chars * sizeof(u16));
                    name_off += chars;
                }
            }
        }

        if (!got_stream) continue;
        name_utf16[name_off] = 0;
        utf16_to_ascii(name_utf16, name_off, entry_name, sizeof(entry_name));

        /* Check name match (case-insensitive) */
        {
            int ci;
            int match = 1;
            for (ci = 0; ; ci++) {
                char ca = name[ci];
                char cb = entry_name[ci];
                if (ca >= 'a' && ca <= 'z') ca -= 32;
                if (cb >= 'a' && cb <= 'z') cb -= 32;
                if (ca != cb) { match = 0; break; }
                if (ca == '\0') break;
            }
            if (!match) continue;
        }

        /* Match! Read-modify-write the sector containing the Stream entry */
        clusters_skip = (u32)(stream_offset / vol->bytes_per_cluster);
        cur = dir_cluster;
        for (i = 0; i < clusters_skip; i++) {
            cur = fat_lookup(vol, cur);
            if (cur == EXFAT_CLUSTER_END || cur == EXFAT_CLUSTER_BAD) return -1;
        }
        off_in_cluster = (u32)(stream_offset % vol->bytes_per_cluster);

        /* Read the stream entry */
        ExfatStreamEntry stream_entry;
        ret = read_cluster(vol, cur, off_in_cluster, &stream_entry, sizeof(stream_entry));
        if (ret < (int)sizeof(stream_entry)) return -3;

        /* Zero the sizes */
        stream_entry.data_length = 0;
        stream_entry.valid_data_length = 0;

        /* Write it back — calculate the physical sector */
        u32 base_sector = cluster_to_sector(vol, cur);
        u32 sec_in_cluster = off_in_cluster / vol->bytes_per_sector;
        u32 off_in_sector = off_in_cluster % vol->bytes_per_sector;

        u8 tmp[EXFAT_SECTOR_SIZE];
        if (read_sector(vol, base_sector + sec_in_cluster, tmp) < 0) return -4;
        memcpy(tmp + off_in_sector, &stream_entry, sizeof(stream_entry));
        if (write_sector(vol, base_sector + sec_in_cluster, tmp) < 0) return -5;

        return 0;
    }
}

/*
 * Open a file.
 */
int exfatOpen(ExfatVolume *vol, const char *path, int flags, ExfatFileHandle *handle)
{
    if (!vol || !vol->mounted || !handle) return -1;

    sceKernelWaitSema(vol->mutex, 1, NULL);

    ExfatFileEntry file_entry;
    ExfatStreamEntry stream_entry;

    int ret = resolve_path(vol, path, &file_entry, &stream_entry);
    if (ret < 0) { sceKernelSignalSema(vol->mutex, 1); return ret; }

    /* Can't open directories with file open */
    if (file_entry.file_attributes & EXFAT_ATTR_DIRECTORY) {
        sceKernelSignalSema(vol->mutex, 1); return -1;
    }

    /* Check read-only */
    if ((flags & PSP_O_WRONLY) && (file_entry.file_attributes & EXFAT_ATTR_READONLY)) {
        sceKernelSignalSema(vol->mutex, 1); return -1;
    }

    memset(handle, 0, sizeof(*handle));
    handle->in_use = 1;
    handle->is_dir = 0;
    handle->first_cluster = stream_entry.first_cluster;
    handle->file_size = stream_entry.data_length;
    handle->valid_size = stream_entry.valid_data_length;
    handle->contiguous = (stream_entry.general_flags & EXFAT_FLAG_CONTIGUOUS) ? 1 : 0;
    handle->file_attributes = file_entry.file_attributes;
    handle->position = 0;
    handle->cur_cluster = stream_entry.first_cluster;
    handle->cluster_offset = 0;
    handle->create_ts = file_entry.create_timestamp;
    handle->modify_ts = file_entry.modify_timestamp;
    handle->access_ts = file_entry.access_timestamp;

    /* Handle truncate */
    if (flags & PSP_O_TRUNC) {
        handle->file_size = 0;
        handle->valid_size = 0;

        /* Write zeroed sizes back to on-disk Stream Extension entry.
         * Find parent directory cluster and file name component. */
        const char *p = path;
        while (*p == '/' || *p == '\\') p++;
        const char *last_sep = NULL;
        const char *s;
        for (s = p; *s; s++) {
            if (*s == '/' || *s == '\\') last_sep = s;
        }
        u32 parent_cluster = vol->root_dir_cluster;
        const char *fname = p;
        if (last_sep) {
            /* Resolve parent directory */
            char parent_path[256];
            int plen = (int)(last_sep - p);
            if (plen > 255) plen = 255;
            memcpy(parent_path, p, plen);
            parent_path[plen] = '\0';
            ExfatFileEntry pf; ExfatStreamEntry ps;
            if (resolve_path(vol, parent_path, &pf, &ps) == 0) {
                parent_cluster = ps.first_cluster;
            }
            fname = last_sep + 1;
            while (*fname == '/' || *fname == '\\') fname++;
        }
        truncate_stream_on_disk(vol, parent_cluster, fname);
    }

    /* Handle append */
    if (flags & PSP_O_APPEND) {
        handle->position = handle->file_size;
        /* Seek to the last occupied cluster (not one past it).
         * When file_size is an exact multiple of bytes_per_cluster,
         * use (file_size - 1) to stay on the last allocated cluster. */
        if (handle->file_size > 0 && handle->first_cluster >= EXFAT_FIRST_DATA_CLUSTER) {
            u32 clusters_to_skip = (u32)((handle->file_size - 1) / vol->bytes_per_cluster);
            if (handle->contiguous) {
                handle->cur_cluster = handle->first_cluster + clusters_to_skip;
            } else {
                handle->cur_cluster = handle->first_cluster;
                u32 i;
                for (i = 0; i < clusters_to_skip; i++) {
                    u32 next = fat_lookup(vol, handle->cur_cluster);
                    if (next == EXFAT_CLUSTER_END || next == EXFAT_CLUSTER_BAD) break;
                    handle->cur_cluster = next;
                }
            }
            handle->cluster_offset = clusters_to_skip;
        }
    }

    sceKernelSignalSema(vol->mutex, 1);
    return 0;
}

/*
 * Close a file.
 */
void exfatClose(ExfatVolume *vol, ExfatFileHandle *handle)
{
    if (!vol || !handle) return;
    sceKernelWaitSema(vol->mutex, 1, NULL);
    if (handle->in_use) {
        memset(handle, 0, sizeof(*handle));
    }
    sceKernelSignalSema(vol->mutex, 1);
}

/*
 * Read from an open file.
 */
int exfatRead(ExfatVolume *vol, ExfatFileHandle *handle, void *buf, int len)
{
    if (!vol || !vol->mounted || !handle || !handle->in_use || !buf) return -1;
    if (len <= 0) return 0;
    if (handle->is_dir) return -1;

    sceKernelWaitSema(vol->mutex, 1, NULL);

    /* Clamp to file size */
    if (handle->position >= (SceOff)handle->file_size) {
        sceKernelSignalSema(vol->mutex, 1); return 0;
    }
    if (handle->position + len > (SceOff)handle->file_size) {
        len = (int)((SceOff)handle->file_size - handle->position);
    }
    if (len <= 0) { sceKernelSignalSema(vol->mutex, 1); return 0; }

    int bytes_read = 0;
    u32 cluster = handle->cur_cluster;

    while (bytes_read < len) {
        if (cluster < EXFAT_FIRST_DATA_CLUSTER ||
            cluster == EXFAT_CLUSTER_END ||
            cluster == EXFAT_CLUSTER_BAD) {
            break;
        }

        /* Calculate offset within current cluster */
        u32 offset_in_cluster = (u32)(handle->position % vol->bytes_per_cluster);
        u32 to_read = vol->bytes_per_cluster - offset_in_cluster;
        if ((int)to_read > len - bytes_read) to_read = len - bytes_read;

        /* Read from cluster */
        int ret = read_cluster(vol, cluster, offset_in_cluster,
                               (u8 *)buf + bytes_read, to_read);
        if (ret < 0) { sceKernelSignalSema(vol->mutex, 1); return ret; }
        if (ret == 0) break;

        bytes_read += ret;
        handle->position += ret;

        /* Move to next cluster if we've consumed this one */
        if ((handle->position % vol->bytes_per_cluster) == 0) {
            if (handle->contiguous) {
                cluster++;
                /* Bounds check for contiguous files */
                if (cluster - handle->first_cluster >=
                    (handle->file_size + vol->bytes_per_cluster - 1) / vol->bytes_per_cluster) {
                    cluster = EXFAT_CLUSTER_END;
                }
            } else {
                cluster = fat_lookup(vol, cluster);
            }
            handle->cur_cluster = cluster;
            handle->cluster_offset++;
        }
    }

    sceKernelSignalSema(vol->mutex, 1);
    return bytes_read;
}

/*
 * Write to an open file.
 * Note: Write support is minimal — extends within existing allocated clusters only.
 * Full write support (cluster allocation, FAT updates, bitmap) is complex and
 * deferred to a future revision. Game saves on exFAT volumes should use FAT32
 * partitions or save to internal storage.
 */
int exfatWrite(ExfatVolume *vol, ExfatFileHandle *handle, const void *buf, int len)
{
    if (!vol || !vol->mounted || !handle || !handle->in_use || !buf) return -1;
    if (!blk_write) return -1;
    if (len <= 0) return 0;
    if (handle->is_dir) return -1;

    sceKernelWaitSema(vol->mutex, 1, NULL);

    int bytes_written = 0;
    u32 cluster = handle->cur_cluster;

    while (bytes_written < len) {
        if (cluster < EXFAT_FIRST_DATA_CLUSTER ||
            cluster == EXFAT_CLUSTER_END ||
            cluster == EXFAT_CLUSTER_BAD) {
            /* Would need cluster allocation — not yet supported */
            break;
        }

        u32 offset_in_cluster = (u32)(handle->position % vol->bytes_per_cluster);
        u32 to_write = vol->bytes_per_cluster - offset_in_cluster;
        if ((int)to_write > len - bytes_written) to_write = len - bytes_written;

        /* Calculate sector and write */
        u32 base_sector = cluster_to_sector(vol, cluster);
        u32 sector_offset_in_cluster = offset_in_cluster / vol->bytes_per_sector;
        u32 offset_in_sector = offset_in_cluster % vol->bytes_per_sector;

        u32 written_chunk = 0;
        while (written_chunk < to_write) {
            u32 cur_sector = base_sector + sector_offset_in_cluster;
            u32 chunk = vol->bytes_per_sector - offset_in_sector;
            if (chunk > to_write - written_chunk) chunk = to_write - written_chunk;

            if (offset_in_sector == 0 && chunk == vol->bytes_per_sector) {
                /* Full sector write */
                if (write_sector(vol, cur_sector,
                                 (const u8 *)buf + bytes_written + written_chunk) < 0) {
                    sceKernelSignalSema(vol->mutex, 1);
                    return bytes_written > 0 ? bytes_written : -2;
                }
            } else {
                /* Partial sector — read-modify-write */
                u8 tmp[EXFAT_SECTOR_SIZE];
                if (read_sector(vol, cur_sector, tmp) < 0) {
                    sceKernelSignalSema(vol->mutex, 1);
                    return bytes_written > 0 ? bytes_written : -2;
                }
                memcpy(tmp + offset_in_sector,
                       (const u8 *)buf + bytes_written + written_chunk, chunk);
                if (write_sector(vol, cur_sector, tmp) < 0) {
                    sceKernelSignalSema(vol->mutex, 1);
                    return bytes_written > 0 ? bytes_written : -2;
                }
            }

            written_chunk += chunk;
            sector_offset_in_cluster++;
            offset_in_sector = 0;
        }

        bytes_written += to_write;
        handle->position += to_write;

        /* Update file size if we wrote past the end */
        if (handle->position > (SceOff)handle->file_size) {
            handle->file_size = handle->position;
        }
        if (handle->position > (SceOff)handle->valid_size) {
            handle->valid_size = handle->position;
        }

        /* Advance cluster */
        if ((handle->position % vol->bytes_per_cluster) == 0) {
            if (handle->contiguous) {
                cluster++;
                /* Bounds check for contiguous files — same as read path */
                if (cluster - handle->first_cluster >=
                    (handle->file_size + vol->bytes_per_cluster - 1) / vol->bytes_per_cluster) {
                    cluster = EXFAT_CLUSTER_END;
                }
            } else {
                cluster = fat_lookup(vol, cluster);
            }
            handle->cur_cluster = cluster;
            handle->cluster_offset++;
        }
    }

    sceKernelSignalSema(vol->mutex, 1);
    return bytes_written;
}

/*
 * Seek within an open file.
 */
SceOff exfatSeek(ExfatVolume *vol, ExfatFileHandle *handle, SceOff offset, int whence)
{
    if (!vol || !vol->mounted || !handle || !handle->in_use) return -1;

    sceKernelWaitSema(vol->mutex, 1, NULL);

    SceOff new_pos;

    switch (whence) {
        case PSP_SEEK_SET:
            new_pos = offset;
            break;
        case PSP_SEEK_CUR:
            new_pos = (SceOff)handle->position + offset;
            break;
        case PSP_SEEK_END:
            new_pos = (SceOff)handle->file_size + offset;
            break;
        default:
            sceKernelSignalSema(vol->mutex, 1); return -1;
    }

    if (new_pos < 0) { sceKernelSignalSema(vol->mutex, 1); return -1; }

    /* For non-directory files, don't seek past file size */
    if (!handle->is_dir && new_pos > (SceOff)handle->file_size) {
        new_pos = (SceOff)handle->file_size;
    }

    /* Update cluster tracking */
    if (new_pos == 0 || handle->first_cluster < EXFAT_FIRST_DATA_CLUSTER) {
        handle->cur_cluster = handle->first_cluster;
        handle->cluster_offset = 0;
    } else {
        u32 target_cluster_idx = (u32)(new_pos / vol->bytes_per_cluster);

        if (handle->contiguous) {
            /* Contiguous: direct calculation */
            handle->cur_cluster = handle->first_cluster + target_cluster_idx;
            handle->cluster_offset = target_cluster_idx;
        } else if (target_cluster_idx >= handle->cluster_offset) {
            /* Forward seek — walk from current position */
            u32 steps = target_cluster_idx - handle->cluster_offset;
            u32 cluster = handle->cur_cluster;
            u32 safety = 0;
            u32 i;
            for (i = 0; i < steps; i++) {
                cluster = fat_lookup(vol, cluster);
                if (cluster == EXFAT_CLUSTER_END || cluster == EXFAT_CLUSTER_BAD) break;
                if (++safety > EXFAT_MAX_CHAIN_LEN) { sceKernelSignalSema(vol->mutex, 1); return -2; }
            }
            handle->cur_cluster = cluster;
            handle->cluster_offset = target_cluster_idx;
        } else {
            /* Backward seek — must restart from beginning */
            u32 cluster = handle->first_cluster;
            u32 safety = 0;
            u32 i;
            for (i = 0; i < target_cluster_idx; i++) {
                cluster = fat_lookup(vol, cluster);
                if (cluster == EXFAT_CLUSTER_END || cluster == EXFAT_CLUSTER_BAD) break;
                if (++safety > EXFAT_MAX_CHAIN_LEN) { sceKernelSignalSema(vol->mutex, 1); return -2; }
            }
            handle->cur_cluster = cluster;
            handle->cluster_offset = target_cluster_idx;
        }
    }

    handle->position = new_pos;
    sceKernelSignalSema(vol->mutex, 1);
    return new_pos;
}

/*
 * Open a directory for enumeration.
 */
int exfatDopen(ExfatVolume *vol, const char *path, ExfatFileHandle *handle)
{
    if (!vol || !vol->mounted || !handle) return -1;

    sceKernelWaitSema(vol->mutex, 1, NULL);

    ExfatFileEntry file_entry;
    ExfatStreamEntry stream_entry;

    int ret = resolve_path(vol, path, &file_entry, &stream_entry);
    if (ret < 0) { sceKernelSignalSema(vol->mutex, 1); return ret; }

    if (!(file_entry.file_attributes & EXFAT_ATTR_DIRECTORY)) {
        sceKernelSignalSema(vol->mutex, 1); return -1;
    }

    memset(handle, 0, sizeof(*handle));
    handle->in_use = 1;
    handle->is_dir = 1;
    handle->first_cluster = stream_entry.first_cluster;
    handle->file_size = stream_entry.data_length;
    handle->valid_size = stream_entry.valid_data_length;
    handle->contiguous = (stream_entry.general_flags & EXFAT_FLAG_CONTIGUOUS) ? 1 : 0;
    handle->file_attributes = file_entry.file_attributes;
    handle->position = 0;
    handle->cur_cluster = stream_entry.first_cluster;
    handle->cluster_offset = 0;
    handle->dir_cluster = stream_entry.first_cluster;
    handle->dir_offset = 0;
    handle->create_ts = file_entry.create_timestamp;
    handle->modify_ts = file_entry.modify_timestamp;
    handle->access_ts = file_entry.access_timestamp;

    sceKernelSignalSema(vol->mutex, 1);
    return 0;
}

/*
 * Read next directory entry.
 */
int exfatDread(ExfatVolume *vol, ExfatFileHandle *handle, SceIoDirent *dirent)
{
    if (!vol || !vol->mounted || !handle || !handle->in_use || !handle->is_dir || !dirent) return -1;

    sceKernelWaitSema(vol->mutex, 1, NULL);

    ExfatFileEntry file_entry;
    ExfatStreamEntry stream_entry;
    char name_buf[256];
    u64 offset = handle->dir_offset;

    int ret = read_dir_entry_set(vol, handle->dir_cluster, &offset,
                                 handle->contiguous,
                                 &file_entry, &stream_entry,
                                 name_buf, sizeof(name_buf));

    if (ret <= 0) { sceKernelSignalSema(vol->mutex, 1); return ret; } /* 0 = end, <0 = error */

    handle->dir_offset = (u32)offset;

    /* Fill PSP dirent */
    memset(dirent, 0, sizeof(*dirent));

    /* Copy name */
    int name_len = 0;
    while (name_buf[name_len] && name_len < 255) name_len++;
    memcpy(dirent->d_name, name_buf, name_len);
    dirent->d_name[name_len] = '\0';

    /* Fill stat */
    dirent->d_stat.st_size = stream_entry.data_length;

    /* Set mode */
    if (file_entry.file_attributes & EXFAT_ATTR_DIRECTORY) {
        dirent->d_stat.st_mode = FIO_S_IFDIR | FIO_S_IRWXU | FIO_S_IRWXG | FIO_S_IRWXO;
        dirent->d_stat.st_attr = FIO_SO_IFDIR | FIO_SO_IROTH | FIO_SO_IWOTH | FIO_SO_IXOTH;
    } else {
        dirent->d_stat.st_mode = FIO_S_IFREG | FIO_S_IRWXU | FIO_S_IRWXG | FIO_S_IRWXO;
        dirent->d_stat.st_attr = FIO_SO_IFREG | FIO_SO_IROTH | FIO_SO_IWOTH | FIO_SO_IXOTH;
    }

    if (file_entry.file_attributes & EXFAT_ATTR_READONLY) {
        dirent->d_stat.st_mode &= ~(FIO_S_IWUSR | FIO_S_IWGRP | FIO_S_IWOTH);
        dirent->d_stat.st_attr &= ~FIO_SO_IWOTH;
    }

    /* Timestamps */
    exfat_ts_to_psp(file_entry.create_timestamp, &dirent->d_stat.sce_st_ctime);
    exfat_ts_to_psp(file_entry.access_timestamp, &dirent->d_stat.sce_st_atime);
    exfat_ts_to_psp(file_entry.modify_timestamp, &dirent->d_stat.sce_st_mtime);

    sceKernelSignalSema(vol->mutex, 1);
    return 1;
}

/*
 * Get file/directory status by path.
 */
int exfatGetstat(ExfatVolume *vol, const char *path, SceIoStat *stat)
{
    if (!vol || !vol->mounted || !stat) return -1;

    sceKernelWaitSema(vol->mutex, 1, NULL);

    ExfatFileEntry file_entry;
    ExfatStreamEntry stream_entry;

    int ret = resolve_path(vol, path, &file_entry, &stream_entry);
    if (ret < 0) { sceKernelSignalSema(vol->mutex, 1); return ret; }

    memset(stat, 0, sizeof(*stat));

    stat->st_size = stream_entry.data_length;

    if (file_entry.file_attributes & EXFAT_ATTR_DIRECTORY) {
        stat->st_mode = FIO_S_IFDIR | FIO_S_IRWXU | FIO_S_IRWXG | FIO_S_IRWXO;
        stat->st_attr = FIO_SO_IFDIR | FIO_SO_IROTH | FIO_SO_IWOTH | FIO_SO_IXOTH;
    } else {
        stat->st_mode = FIO_S_IFREG | FIO_S_IRWXU | FIO_S_IRWXG | FIO_S_IRWXO;
        stat->st_attr = FIO_SO_IFREG | FIO_SO_IROTH | FIO_SO_IWOTH | FIO_SO_IXOTH;
    }

    if (file_entry.file_attributes & EXFAT_ATTR_READONLY) {
        stat->st_mode &= ~(FIO_S_IWUSR | FIO_S_IWGRP | FIO_S_IWOTH);
        stat->st_attr &= ~FIO_SO_IWOTH;
    }

    exfat_ts_to_psp(file_entry.create_timestamp, &stat->sce_st_ctime);
    exfat_ts_to_psp(file_entry.access_timestamp, &stat->sce_st_atime);
    exfat_ts_to_psp(file_entry.modify_timestamp, &stat->sce_st_mtime);

    sceKernelSignalSema(vol->mutex, 1);
    return 0;
}

/*
 * Create directory, remove directory, remove file, rename.
 * These require cluster allocation / deallocation and bitmap updates.
 * Stubbed for now — returns SCE_KERNEL_ERROR_UNSUP.
 */
int exfatMkdir(ExfatVolume *vol, const char *path)
{
    (void)vol; (void)path;
    return 0x80020325; /* SCE_KERNEL_ERROR_UNSUP */
}

int exfatRmdir(ExfatVolume *vol, const char *path)
{
    (void)vol; (void)path;
    return 0x80020325;
}

int exfatRemove(ExfatVolume *vol, const char *path)
{
    (void)vol; (void)path;
    return 0x80020325;
}

int exfatRename(ExfatVolume *vol, const char *oldpath, const char *newpath)
{
    (void)vol; (void)oldpath; (void)newpath;
    return 0x80020325;
}
