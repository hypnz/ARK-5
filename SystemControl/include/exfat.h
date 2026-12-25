/*
 * exfat.h — exFAT filesystem driver for ARK-5
 *
 * Implements exFAT support for PSP Memory Stick (via microSD adapter)
 * to allow cards >32GB formatted as exFAT.
 *
 * Architecture:
 *   - Hooks the fatms IO driver at registration time
 *   - Detects exFAT volumes by reading the Volume Boot Record
 *   - Replaces fatms function table with exFAT-aware implementations
 *   - Uses msstor block driver for raw sector I/O
 *
 * Based on the Microsoft exFAT specification (publicly released 2019).
 */

#ifndef __EXFAT_H__
#define __EXFAT_H__

#include <pspsdk.h>
#include <pspkernel.h>
#include <pspiofilemgr_kernel.h>

/* ============================================================
 * exFAT on-disk structures
 * ============================================================ */

/* Volume Boot Record (VBR) — first sector of exFAT volume */
typedef struct __attribute__((packed)) {
    u8  jump_boot[3];           /* 0x00: EB 76 90 */
    u8  fs_name[8];             /* 0x03: "EXFAT   " */
    u8  must_be_zero[53];       /* 0x0B: zeroed (was BPB in FAT32) */
    u64 partition_offset;       /* 0x40: sectors from media start */
    u64 volume_length;          /* 0x48: total sectors in volume */
    u32 fat_offset;             /* 0x50: sectors from volume start to FAT */
    u32 fat_length;             /* 0x54: FAT size in sectors */
    u32 cluster_heap_offset;    /* 0x58: sectors from volume start to data */
    u32 cluster_count;          /* 0x5C: total data clusters */
    u32 root_dir_cluster;       /* 0x60: first cluster of root directory */
    u32 volume_serial;          /* 0x64: volume serial number */
    u16 fs_revision;            /* 0x68: exFAT version (usually 0x0100) */
    u16 volume_flags;           /* 0x6A: volume state flags */
    u8  bytes_per_sector_shift; /* 0x6C: log2(bytes per sector), 9..12 */
    u8  sectors_per_cluster_shift; /* 0x6D: log2(sectors per cluster) */
    u8  num_fats;               /* 0x6E: usually 1, can be 2 */
    u8  drive_select;           /* 0x6F: INT 13h drive number */
    u8  percent_in_use;         /* 0x70: 0..100 or 0xFF=unknown */
    u8  reserved[7];            /* 0x71: reserved */
    u8  boot_code[390];         /* 0x78: bootstrap code */
    u16 boot_signature;         /* 0x1FE: 0xAA55 */
} ExfatVBR;

/* Verify VBR layout at compile time */
_Static_assert(sizeof(ExfatVBR) == 512, "ExfatVBR must be 512 bytes");

/* FAT entry constants */
#define EXFAT_CLUSTER_FREE      0x00000000
#define EXFAT_CLUSTER_BAD       0xFFFFFFF7
#define EXFAT_CLUSTER_END       0xFFFFFFFF
#define EXFAT_FIRST_DATA_CLUSTER 2  /* clusters 0 and 1 are reserved */

/* Volume flags */
#define EXFAT_FLAG_ACTIVE_FAT   0x0001  /* which FAT is active (0=first) */
#define EXFAT_FLAG_DIRTY        0x0002  /* volume not cleanly unmounted */
#define EXFAT_FLAG_MEDIA_FAIL   0x0004  /* media failure detected */

/* Directory entry types */
#define EXFAT_ENTRY_EOD         0x00    /* end of directory */
#define EXFAT_ENTRY_BITMAP      0x81    /* allocation bitmap */
#define EXFAT_ENTRY_UPCASE      0x82    /* up-case table */
#define EXFAT_ENTRY_LABEL       0x83    /* volume label */
#define EXFAT_ENTRY_FILE        0x85    /* file/directory */
#define EXFAT_ENTRY_STREAM      0xC0    /* stream extension */
#define EXFAT_ENTRY_NAME        0xC1    /* file name extension */

/* File attributes (in File Directory Entry) */
#define EXFAT_ATTR_READONLY     0x01
#define EXFAT_ATTR_HIDDEN       0x02
#define EXFAT_ATTR_SYSTEM       0x04
#define EXFAT_ATTR_DIRECTORY    0x10
#define EXFAT_ATTR_ARCHIVE      0x20

/* No-FAT-chain flag (in Stream Extension) */
#define EXFAT_FLAG_CONTIGUOUS   0x02    /* data is contiguous, skip FAT */

/* Generic directory entry (32 bytes, type at offset 0) */
typedef struct __attribute__((packed)) {
    u8  entry_type;
    u8  data[31];
} ExfatDirEntryRaw;

_Static_assert(sizeof(ExfatDirEntryRaw) == 32, "dir entry must be 32 bytes");

/* File Directory Entry (type 0x85) */
typedef struct __attribute__((packed)) {
    u8  entry_type;             /* 0x85 */
    u8  secondary_count;        /* number of secondary entries following */
    u16 set_checksum;           /* checksum of this entry set */
    u16 file_attributes;        /* EXFAT_ATTR_* */
    u16 reserved1;
    u32 create_timestamp;       /* creation time */
    u32 modify_timestamp;       /* last modification time */
    u32 access_timestamp;       /* last access time */
    u8  create_10ms;            /* 10ms increments for creation */
    u8  modify_10ms;            /* 10ms increments for modification */
    u8  create_utc_offset;
    u8  modify_utc_offset;
    u8  access_utc_offset;
    u8  reserved2[7];
} ExfatFileEntry;

_Static_assert(sizeof(ExfatFileEntry) == 32, "file entry must be 32 bytes");

/* Stream Extension Entry (type 0xC0) */
typedef struct __attribute__((packed)) {
    u8  entry_type;             /* 0xC0 */
    u8  general_flags;          /* bit 0: alloc possible, bit 1: no-FAT-chain */
    u8  reserved1;
    u8  name_length;            /* filename length in Unicode chars */
    u16 name_hash;              /* hash of up-cased name */
    u16 reserved2;
    u64 valid_data_length;      /* bytes of valid data */
    u32 reserved3;
    u32 first_cluster;          /* first cluster of data */
    u64 data_length;            /* allocated size in bytes */
} ExfatStreamEntry;

_Static_assert(sizeof(ExfatStreamEntry) == 32, "stream entry must be 32 bytes");

/* File Name Entry (type 0xC1) */
typedef struct __attribute__((packed)) {
    u8  entry_type;             /* 0xC1 */
    u8  general_flags;
    u16 file_name[15];          /* up to 15 UTF-16LE characters */
} ExfatNameEntry;

_Static_assert(sizeof(ExfatNameEntry) == 32, "name entry must be 32 bytes");

/* Allocation Bitmap Entry (type 0x81) */
typedef struct __attribute__((packed)) {
    u8  entry_type;             /* 0x81 */
    u8  bitmap_flags;           /* bit 0: which bitmap (0=first) */
    u8  reserved[18];
    u32 first_cluster;
    u64 data_length;
} ExfatBitmapEntry;

_Static_assert(sizeof(ExfatBitmapEntry) == 32, "bitmap entry must be 32 bytes");


/* ============================================================
 * exFAT timestamp format
 * ============================================================
 *
 * 32-bit packed: YYYYYYYMMMMDDDDD HHHHHmmmmmmSSSSS
 *   Year:   bits 25-31 (0 = 1980)
 *   Month:  bits 21-24 (1-12)
 *   Day:    bits 16-20 (1-31)
 *   Hour:   bits 11-15 (0-23)
 *   Minute: bits 5-10  (0-59)
 *   Second: bits 0-4   (0-29, multiply by 2 for actual seconds)
 */
#define EXFAT_TS_YEAR(ts)   (((ts) >> 25) & 0x7F)
#define EXFAT_TS_MONTH(ts)  (((ts) >> 21) & 0x0F)
#define EXFAT_TS_DAY(ts)    (((ts) >> 16) & 0x1F)
#define EXFAT_TS_HOUR(ts)   (((ts) >> 11) & 0x1F)
#define EXFAT_TS_MINUTE(ts) (((ts) >>  5) & 0x3F)
#define EXFAT_TS_SECOND(ts) (((ts) & 0x1F) * 2)


/* ============================================================
 * Runtime structures
 * ============================================================ */

/* Maximum open files/dirs at once (PSP typically has 10-20 fds) */
#define EXFAT_MAX_OPEN_FILES 32

/* Maximum path component length (exFAT supports 255 UTF-16 chars) */
#define EXFAT_MAX_NAME_LEN   255

/* Sector buffer size (we use 512 bytes; exFAT can be 512-4096 but
 * Memory Stick sector size is always 512) */
#define EXFAT_SECTOR_SIZE    512

/* Maximum cluster chain lookup depth to prevent infinite loops */
#define EXFAT_MAX_CHAIN_LEN  0x10000000

/* Volume mount context */
typedef struct {
    /* Block device access */
    PspIoDrv *block_drv;        /* msstor block device driver */
    PspIoDrvArg block_drv_arg;  /* driver arg for block device calls */
    int block_fd;               /* kernel fd for block device (-1 if using driver directly) */

    /* Volume geometry (from VBR) */
    u32 bytes_per_sector;       /* 1 << bytes_per_sector_shift */
    u32 sectors_per_cluster;    /* 1 << sectors_per_cluster_shift */
    u32 bytes_per_cluster;      /* bytes_per_sector * sectors_per_cluster */
    u32 cluster_heap_offset;    /* sector offset to data area */
    u32 cluster_count;          /* total data clusters */
    u32 fat_offset;             /* sector offset to FAT */
    u32 fat_length;             /* FAT size in sectors */
    u32 root_dir_cluster;       /* first cluster of root directory */
    u8  bytes_per_sector_shift;
    u8  sectors_per_cluster_shift;

    /* State */
    int mounted;                /* 1 if volume is mounted */
    SceUID mutex;               /* serializes filesystem operations */

    /* Sector cache — small buffer to avoid repeated reads */
    u8  *sector_buf;            /* one-sector read buffer */
    u32 cached_sector;          /* sector number in buffer, or 0xFFFFFFFF */
    SceUID sector_buf_memid;    /* kernel memory block ID */

    /* FAT cache — caches a window of FAT entries */
    u32 *fat_cache;             /* cached FAT sector data */
    u32 fat_cache_sector;       /* which FAT sector is cached */
    SceUID fat_cache_memid;     /* kernel memory block ID */
} ExfatVolume;

/* Per-file/directory handle */
typedef struct {
    int in_use;                 /* 1 if this slot is allocated */
    int is_dir;                 /* 1 for directory, 0 for file */

    /* File location */
    u32 first_cluster;          /* first cluster of file data */
    u64 file_size;              /* total file size in bytes */
    u64 valid_size;             /* valid data length */
    u8  contiguous;             /* 1 if no-FAT-chain flag set */
    u16 file_attributes;        /* EXFAT_ATTR_* */

    /* Current position tracking */
    u64 position;               /* current read/write position */
    u32 cur_cluster;            /* cluster at current position */
    u32 cluster_offset;         /* cluster index from start (0-based) */

    /* Directory enumeration state */
    u32 dir_cluster;            /* current cluster being enumerated */
    u32 dir_offset;             /* byte offset within current cluster */

    /* Timestamps */
    u32 create_ts;
    u32 modify_ts;
    u32 access_ts;
} ExfatFileHandle;


/* ============================================================
 * Public API — called from exfat_drv.c
 * ============================================================ */

/**
 * Detect if a volume is exFAT by reading sector 0.
 * @param drv_name  Block device driver name (e.g. "msstor0p")
 * @return 1 if exFAT, 0 if not, <0 on error
 */
int exfatDetectVolume(const char *drv_name);

/**
 * Mount the exFAT volume.
 * @param vol       Volume context to initialize
 * @param drv_name  Block device driver name
 * @return 0 on success, <0 on error
 */
int exfatMount(ExfatVolume *vol, const char *drv_name);

/**
 * Unmount the exFAT volume and free resources.
 * @param vol  Volume context
 */
void exfatUnmount(ExfatVolume *vol);

/**
 * Open a file or directory by path.
 * @param vol       Mounted volume
 * @param path      Path relative to volume root (e.g. "PSP/GAME/xxx/EBOOT.PBP")
 * @param flags     PSP open flags (PSP_O_RDONLY etc.)
 * @param handle    Output: file handle (caller allocates)
 * @return 0 on success, <0 on error
 */
int exfatOpen(ExfatVolume *vol, const char *path, int flags, ExfatFileHandle *handle);

/**
 * Close a file handle.
 * @param vol     Mounted volume
 * @param handle  File handle to close
 */
void exfatClose(ExfatVolume *vol, ExfatFileHandle *handle);

/**
 * Read data from an open file.
 * @param vol     Mounted volume
 * @param handle  File handle
 * @param buf     Output buffer
 * @param len     Bytes to read
 * @return bytes read, 0 on EOF, <0 on error
 */
int exfatRead(ExfatVolume *vol, ExfatFileHandle *handle, void *buf, int len);

/**
 * Write data to an open file.
 * @param vol     Mounted volume
 * @param handle  File handle
 * @param buf     Data to write
 * @param len     Bytes to write
 * @return bytes written, <0 on error
 */
int exfatWrite(ExfatVolume *vol, ExfatFileHandle *handle, const void *buf, int len);

/**
 * Seek within an open file.
 * @param vol     Mounted volume
 * @param handle  File handle
 * @param offset  Seek offset
 * @param whence  PSP_SEEK_SET/CUR/END
 * @return new position, <0 on error
 */
SceOff exfatSeek(ExfatVolume *vol, ExfatFileHandle *handle, SceOff offset, int whence);

/**
 * Open a directory for enumeration.
 * @param vol       Mounted volume
 * @param path      Directory path
 * @param handle    Output: directory handle
 * @return 0 on success, <0 on error
 */
int exfatDopen(ExfatVolume *vol, const char *path, ExfatFileHandle *handle);

/**
 * Read next directory entry.
 * @param vol     Mounted volume
 * @param handle  Directory handle
 * @param dirent  Output: PSP directory entry
 * @return 1 if entry read, 0 if end of dir, <0 on error
 */
int exfatDread(ExfatVolume *vol, ExfatFileHandle *handle, SceIoDirent *dirent);

/**
 * Get file/directory status by path.
 * @param vol   Mounted volume
 * @param path  File path
 * @param stat  Output: PSP stat structure
 * @return 0 on success, <0 on error
 */
int exfatGetstat(ExfatVolume *vol, const char *path, SceIoStat *stat);

/**
 * Create a directory.
 * @param vol   Mounted volume
 * @param path  Directory path to create
 * @return 0 on success, <0 on error
 */
int exfatMkdir(ExfatVolume *vol, const char *path);

/**
 * Remove an empty directory.
 * @param vol   Mounted volume
 * @param path  Directory path to remove
 * @return 0 on success, <0 on error
 */
int exfatRmdir(ExfatVolume *vol, const char *path);

/**
 * Remove a file.
 * @param vol   Mounted volume
 * @param path  File path to remove
 * @return 0 on success, <0 on error
 */
int exfatRemove(ExfatVolume *vol, const char *path);

/**
 * Rename a file or directory.
 * @param vol       Mounted volume
 * @param oldpath   Current path
 * @param newpath   New path
 * @return 0 on success, <0 on error
 */
int exfatRename(ExfatVolume *vol, const char *oldpath, const char *newpath);

/**
 * Initialize the exFAT driver subsystem.
 * Called once during ARK-5 boot.
 * @return 0 on success, <0 on error
 */
int exfatDriverInit(void);

/**
 * Check if exFAT driver is active (volume mounted as exFAT).
 * @return 1 if active, 0 if not
 */
int exfatIsActive(void);

#endif /* __EXFAT_H__ */
