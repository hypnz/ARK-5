/*
 * fpspatch.h — 60fps patch auto-apply framework for ARK-5
 *
 * Patches games to run at 60fps by NOPing vblank waits and adjusting
 * timing constants at the kernel level, applied per-module at load time.
 *
 * Copyright (C) 2026 ARK-5 Contributors
 * Licensed under GPLv3+
 */

#ifndef STARGATE_FPSPATCH_H
#define STARGATE_FPSPATCH_H

#include <pspsdk.h>
#include <pspkernel.h>

/* ------------------------------------------------------------------ */
/*  Patch entry types                                                  */
/* ------------------------------------------------------------------ */

enum FpsPatchType {
    FPS_PATCH_NOP       = 0, /* Write NOP (0x00000000) at offset           */
    FPS_PATCH_WORD      = 1, /* Write a 32-bit value at offset             */
    FPS_PATCH_HALF      = 2, /* Write a 16-bit value at offset             */
    FPS_PATCH_BYTE      = 3, /* Write an 8-bit value at offset             */
    FPS_PATCH_HOOK_IMPORT = 4, /* Hook an import NID with a stub function  */
};

/* A single patch operation within a module */
typedef struct {
    u32 offset;         /* Offset from mod->text_addr (types 0-3)        */
                        /* For HOOK_IMPORT: the NID to hook               */
    u32 original;       /* Expected original value (0 = skip check)       */
    u32 patch_value;    /* Value to write (NOP type ignores this)         */
    u8  type;           /* One of FpsPatchType                            */
    u8  pad[3];
} FpsPatchEntry;

/* A set of patches for one module in one game */
typedef struct {
    const char*          game_id;     /* 9-char game ID, e.g. "ULUS10391"   */
    const char*          mod_name;    /* Module name to match, or NULL for  */
                                      /* game-ID-only patches               */
    const FpsPatchEntry* patches;     /* Array of patch entries             */
    u8                   patch_count; /* Number of entries in patches[]     */
    u8                   pad[3];
} FpsPatchSet;

/* Maximum patches loaded from a single file */
#define FPS_FILE_MAX_PATCHES 64

/* File patch path relative to ARK folder: 60FPS/<GAMEID>.TXT */
#define FPS_PATCH_DIR "60FPS"

/* ------------------------------------------------------------------ */
/*  API                                                                */
/* ------------------------------------------------------------------ */

/*
 * Apply 60fps patches for a specific module that just loaded.
 * Called from applyFixesByModule() in gamefix.c.
 * Checks both built-in database and file-based patches.
 */
void applyFpsPatchesByModule(SceModule* mod, const char* gameid);

/*
 * Apply game-ID-only patches (no module name match needed).
 * Called from applyFixesByGameId() in gamefix.c.
 */
void applyFpsPatchesByGameId(const char* gameid);

#endif /* STARGATE_FPSPATCH_H */
