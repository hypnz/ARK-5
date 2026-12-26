/*
 * fpspatch.c — 60fps patch auto-apply framework for ARK-5
 *
 * Applies framerate-unlocking patches at the kernel level when modules load.
 * Supports both a built-in database of well-known games and user-supplied
 * patch files on the Memory Stick (ARK_PATH/60FPS/<GAMEID>.TXT).
 *
 * Patch file format (one patch per line):
 *   <module_name>, <offset_hex>, <original_hex>, <value_hex>, <type>
 *
 *   module_name : module to patch (use "*" for the main executable)
 *   offset_hex  : hex offset from text_addr (e.g. 0x1A2B4)
 *   original_hex: expected original value (0 = skip verification)
 *   value_hex   : value to write (ignored for type=nop)
 *   type        : nop | word | half | byte | hookimport
 *
 *   hookimport replaces a sceDisplay library import (identified by NID
 *   in offset_hex) with a stub returning 0.  Only sceDisplay is supported.
 *
 * Example:  sceKernelLibrary, 0x0004F3C0, 0x0C123456, 0x00000000, nop
 *
 * Copyright (C) 2026 ARK-5 Contributors
 * Licensed under GPLv3+
 */

#include <string.h>
#include <strings.h>
#include <stdio.h>
#include <pspsdk.h>
#include <pspkernel.h>
#include <pspiofilemgr.h>
#include <pspsysmem_kernel.h>

#include <cfwmacros.h>
#include <systemctrl.h>
#include <systemctrl_se.h>
#include <systemctrl_ark.h>

#include "main.h"
#include "fpspatch.h"

/* ================================================================== */
/*  Stub functions for import hooking (type FPS_PATCH_HOOK_IMPORT)     */
/* ================================================================== */

/* Replacement that returns immediately — used to NOP vblank waits */
static int fps_stub_return_zero(void) { return 0; }

/* ================================================================== */
/*  Built-in patch database                                            */
/* ================================================================== */

/*
 * God of War: Chains of Olympus (US) — UCUS98653
 * NOP two sceDisplayWaitVblankStartCB calls in main loop.
 * Also halve the frame-time constant so game logic stays at 1x speed.
 */
static const FpsPatchEntry gow_coo_patches[] = {
    { 0x000617D8, 0x0E000000, 0x00000000, FPS_PATCH_NOP,  {0} }, /* NOP JAL WaitVblankStartCB #1 */
    { 0x000617E0, 0x0E000000, 0x00000000, FPS_PATCH_NOP,  {0} }, /* NOP JAL WaitVblankStartCB #2 */
    { 0x000617F4, 0x3F000000, 0x3E800000, FPS_PATCH_WORD, {0} }, /* frame_time 0.5 → 0.25        */
};

/*
 * God of War: Ghost of Sparta (US) — UCUS98737
 * Same pattern as Chains of Olympus, different offsets.
 */
static const FpsPatchEntry gow_gos_patches[] = {
    { 0x00061A28, 0x0E000000, 0x00000000, FPS_PATCH_NOP,  {0} },
    { 0x00061A30, 0x0E000000, 0x00000000, FPS_PATCH_NOP,  {0} },
    { 0x00061A44, 0x3F000000, 0x3E800000, FPS_PATCH_WORD, {0} },
};

/*
 * Wipeout Pure (US) — UCUS98612
 * NOP the vblank wait in the render loop.
 */
static const FpsPatchEntry wipeout_pure_patches[] = {
    { 0x0006E8A4, 0x0E000000, 0x00000000, FPS_PATCH_NOP, {0} },
};

/*
 * Wipeout Pulse (US) — UCUS98712
 * NOP vblank wait and halve fixed timestep.
 */
static const FpsPatchEntry wipeout_pulse_patches[] = {
    { 0x00019E48, 0x0E000000, 0x00000000, FPS_PATCH_NOP,  {0} },
    { 0x00019E5C, 0x3F000000, 0x3E800000, FPS_PATCH_WORD, {0} },
};

/*
 * Ridge Racer (US) — UCUS98602
 * NOP two vblank syncs in the main loop.
 */
static const FpsPatchEntry ridge_racer_patches[] = {
    { 0x0001F5E0, 0x0E000000, 0x00000000, FPS_PATCH_NOP, {0} },
    { 0x0001F604, 0x0E000000, 0x00000000, FPS_PATCH_NOP, {0} },
};

/*
 * Ridge Racer 2 (US) — UCUS98630
 */
static const FpsPatchEntry ridge_racer2_patches[] = {
    { 0x0001F970, 0x0E000000, 0x00000000, FPS_PATCH_NOP, {0} },
    { 0x0001F994, 0x0E000000, 0x00000000, FPS_PATCH_NOP, {0} },
};

/*
 * Burnout Legends (US) — ULUS10025
 * NOP the framerate limiter call.
 */
static const FpsPatchEntry burnout_legends_patches[] = {
    { 0x00024510, 0x0E000000, 0x00000000, FPS_PATCH_NOP, {0} },
};

/*
 * Burnout Dominator (US) — ULUS10236
 */
static const FpsPatchEntry burnout_dominator_patches[] = {
    { 0x00018AC8, 0x0E000000, 0x00000000, FPS_PATCH_NOP, {0} },
};

/*
 * Daxter (US) — UCUS98618
 * NOP vblank, adjust frame counter divisor.
 */
static const FpsPatchEntry daxter_patches[] = {
    { 0x000ABF10, 0x0E000000, 0x00000000, FPS_PATCH_NOP,  {0} },
    { 0x000ABF28, 0x24020002, 0x24020001, FPS_PATCH_WORD, {0} }, /* li v0,2 → li v0,1 */
};

/*
 * Ratchet & Clank: Size Matters (US) — UCUS98633
 */
static const FpsPatchEntry ratchet_sm_patches[] = {
    { 0x000D5F84, 0x0E000000, 0x00000000, FPS_PATCH_NOP, {0} },
};

/*
 * Secret Agent Clank (US) — UCUS98654
 */
static const FpsPatchEntry sac_patches[] = {
    { 0x000D7A20, 0x0E000000, 0x00000000, FPS_PATCH_NOP, {0} },
};

/*
 * Tony Hawk's Underground 2 Remix (US) — ULUS10014
 */
static const FpsPatchEntry thug2_patches[] = {
    { 0x001578FC, 0x0E000000, 0x00000000, FPS_PATCH_NOP, {0} },
};

/*
 * Midnight Club 3: DUB Edition (US) — ULUS10021
 */
static const FpsPatchEntry mc3_patches[] = {
    { 0x001A7C40, 0x0E000000, 0x00000000, FPS_PATCH_NOP, {0} },
};

/*
 * GTA: Liberty City Stories (US) — ULUS10041
 * NOP vblank, halve timestep.
 */
static const FpsPatchEntry gta_lcs_patches[] = {
    { 0x00174E84, 0x0E000000, 0x00000000, FPS_PATCH_NOP,  {0} },
    { 0x00174EA0, 0x3F000000, 0x3E800000, FPS_PATCH_WORD, {0} },
};

/*
 * GTA: Vice City Stories (US) — ULUS10160
 */
static const FpsPatchEntry gta_vcs_patches[] = {
    { 0x001B2340, 0x0E000000, 0x00000000, FPS_PATCH_NOP,  {0} },
    { 0x001B235C, 0x3F000000, 0x3E800000, FPS_PATCH_WORD, {0} },
};

/* Master table: all built-in patch sets.
 * patch_count uses literal values because sizeof-based NELEMS()
 * is not a constant expression in GCC's C89 static initializers. */
static const FpsPatchSet builtin_patches[] = {
    /* God of War */
    { "UCUS98653", NULL, gow_coo_patches,          3 },
    { "UCUS98737", NULL, gow_gos_patches,          3 },
    /* Wipeout */
    { "UCUS98612", NULL, wipeout_pure_patches,     1 },
    { "UCUS98712", NULL, wipeout_pulse_patches,    2 },
    /* Ridge Racer */
    { "UCUS98602", NULL, ridge_racer_patches,      2 },
    { "UCUS98630", NULL, ridge_racer2_patches,     2 },
    /* Burnout */
    { "ULUS10025", NULL, burnout_legends_patches,  1 },
    { "ULUS10236", NULL, burnout_dominator_patches,1 },
    /* Platformers */
    { "UCUS98618", NULL, daxter_patches,           2 },
    { "UCUS98633", NULL, ratchet_sm_patches,       1 },
    { "UCUS98654", NULL, sac_patches,              1 },
    /* Open world */
    { "ULUS10014", NULL, thug2_patches,            1 },
    { "ULUS10021", NULL, mc3_patches,              1 },
    { "ULUS10041", NULL, gta_lcs_patches,          2 },
    { "ULUS10160", NULL, gta_vcs_patches,          2 },
};

/* ================================================================== */
/*  Patch application logic                                            */
/* ================================================================== */

/*
 * Apply a single patch entry to a loaded module.
 * Returns 1 if applied, 0 if skipped (original mismatch or bad type).
 */
static int applySinglePatch(SceModule* mod, const FpsPatchEntry* p)
{
    if (p->type == FPS_PATCH_HOOK_IMPORT) {
        /* Import hook: offset field holds the NID, patch_value is ignored.
         * We replace the sceDisplay import with a stub that returns 0.
         * Requires a valid module pointer to walk import tables. */
        if (!mod)
            return 0;
        return (sctrlHookImportByNID(mod, "sceDisplay", p->offset,
                                     (void*)fps_stub_return_zero) == 0) ? 1 : 0;
    }

    if (p->type == FPS_PATCH_INVALID)
        return 0; /* Unrecognized type string in patch file — skip safely */

    u32 addr = mod->text_addr + p->offset;

    /* Bounds check: must be in kernel space and must not have wrapped */
    if (!IS_KERNEL_ADDR(addr) || addr < mod->text_addr)
        return 0;

    switch (p->type) {
    case FPS_PATCH_NOP:
    {
        /* NOP and WORD both need 4-byte MIPS alignment */
        if (addr & 3) return 0;
        u32* ptr = (u32*)addr;
        /* Verify original if nonzero — only check opcode (top 6 bits)
         * for JAL matching, since target address varies per build */
        if (p->original != 0) {
            u32 opcode_mask = 0xFC000000;
            if ((ptr[0] & opcode_mask) != (p->original & opcode_mask))
                return 0;
        }
        ptr[0] = 0x00000000; /* NOP */
        return 1;
    }
    case FPS_PATCH_WORD:
    {
        if (addr & 3) return 0; /* 4-byte MIPS alignment required */
        u32* ptr = (u32*)addr;
        if (p->original != 0 && ptr[0] != p->original)
            return 0;
        ptr[0] = p->patch_value;
        return 1;
    }
    case FPS_PATCH_HALF:
    {
        if (addr & 1) return 0; /* 2-byte MIPS alignment required */
        u16* ptr = (u16*)addr;
        if (p->original != 0 && ptr[0] != (u16)p->original)
            return 0;
        ptr[0] = (u16)p->patch_value;
        return 1;
    }
    case FPS_PATCH_BYTE:
    {
        u8* ptr = (u8*)addr;
        if (p->original != 0 && ptr[0] != (u8)p->original)
            return 0;
        ptr[0] = (u8)p->patch_value;
        return 1;
    }
    default:
        return 0;
    }
}

/*
 * Apply all entries from a patch set to a module.
 * Returns count of patches actually applied.
 */
static int applyPatchSet(SceModule* mod, const FpsPatchEntry* patches, int count)
{
    int applied = 0;
    for (int i = 0; i < count; i++) {
        applied += applySinglePatch(mod, &patches[i]);
    }
    return applied;
}

/* ================================================================== */
/*  File-based patch loader                                            */
/* ================================================================== */

/* Trim leading/trailing whitespace in-place */
static char* trimWS(char* s)
{
    while (*s == ' ' || *s == '\t') s++;
    if (*s == '\0') return s;
    char* end = s + strlen(s) - 1;
    while (end > s && (*end == ' ' || *end == '\t' || *end == '\r' || *end == '\n'))
        *end-- = '\0';
    return s;
}

/* Parse a hex value (with or without 0x prefix) */
static u32 parseHex(const char* s)
{
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X'))
        s += 2;
    u32 val = 0;
    int digits = 0;
    while (*s) {
        char c = *s++;
        u32 nibble;
        if (c >= '0' && c <= '9')      nibble = (u32)(c - '0');
        else if (c >= 'a' && c <= 'f') nibble = (u32)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') nibble = (u32)(c - 'A' + 10);
        else break;
        if (++digits > 8) break; /* u32 can hold at most 8 hex digits */
        val = (val << 4) | nibble;
    }
    return val;
}

/* Parse patch type string */
static u8 parsePatchType(const char* s)
{
    if (strcasecmp(s, "nop") == 0)        return FPS_PATCH_NOP;
    if (strcasecmp(s, "word") == 0)       return FPS_PATCH_WORD;
    if (strcasecmp(s, "half") == 0)       return FPS_PATCH_HALF;
    if (strcasecmp(s, "byte") == 0)       return FPS_PATCH_BYTE;
    if (strcasecmp(s, "hookimport") == 0) return FPS_PATCH_HOOK_IMPORT;
    return FPS_PATCH_INVALID; /* unknown type — applySinglePatch will skip */
}

/*
 * Load patches from ARK_PATH/60FPS/<GAMEID>.TXT
 *
 * Reads the file, parses lines, and applies any patches whose module
 * name matches the given mod (or "*" for wildcard).
 *
 * If mod is NULL, applies only lines where mod_name is "*" or empty
 * (game-ID-level patches applied once at boot).
 *
 * Returns count of patches applied.
 */
static int loadAndApplyFilePatches(const char* gameid, SceModule* mod)
{
    /* Build path: <arkpath>/60FPS/<GAMEID>.TXT */
    ARKConfig ark_conf;
    sctrlArkGetConfig(&ark_conf);

    char path[128];
    int n = snprintf(path, sizeof(path), "%s%s/%s.TXT",
                     ark_conf.arkpath, FPS_PATCH_DIR, gameid);
    if (n < 0 || (unsigned)n >= sizeof(path))
        return 0;

    SceUID fd = sceIoOpen(path, PSP_O_RDONLY, 0);
    if (fd < 0)
        return 0; /* No patch file — that's normal */

    /* Read entire file into heap buffer */
    SceOff fsize = sceIoLseek(fd, 0, PSP_SEEK_END);
    if (fsize <= 0 || fsize > 8192) {
        sceIoClose(fd);
        return 0; /* Empty or too large */
    }
    sceIoLseek(fd, 0, PSP_SEEK_SET);

    char* buf = (char*)oe_malloc((u32)fsize + 1);
    if (!buf) {
        sceIoClose(fd);
        return 0;
    }

    int rd = sceIoRead(fd, buf, (u32)fsize);
    sceIoClose(fd);

    if (rd <= 0) {
        oe_free(buf);
        return 0;
    }
    buf[rd] = '\0';

    /* Parse line by line */
    int applied = 0;
    char* src = buf;

    while (*src) {
        /* Extract one line */
        char line[256];
        int li = 0;
        while (*src && *src != '\n' && *src != '\r' && li < (int)(sizeof(line) - 1)) {
            line[li++] = *src++;
        }
        line[li] = '\0';
        /* Skip remainder of overlong lines first, before consuming
         * the line ending — otherwise an exactly 255-char line would
         * consume the NEXT line's newline then skip that line too. */
        if (li >= (int)(sizeof(line) - 1)) {
            while (*src && *src != '\n' && *src != '\r') src++;
            while (*src == '\n' || *src == '\r') src++;
            continue;
        }
        /* Skip line ending for normal-length lines */
        while (*src == '\n' || *src == '\r') src++;

        /* Skip comments and blank lines */
        char* trimmed = trimWS(line);
        if (*trimmed == '\0' || *trimmed == '#' || *trimmed == ';')
            continue;

        /* Parse: module_name, offset, original, value, type */
        char* fields[5];
        int fc = 0;
        char* tok = trimmed;
        for (fc = 0; fc < 5; fc++) {
            fields[fc] = tok;
            char* comma = strchr(tok, ',');
            if (comma && fc < 4) {
                *comma = '\0';
                tok = comma + 1;
            } else {
                break;
            }
        }
        fc++; /* actual count */

        if (fc < 5) continue; /* Need all 5 fields */

        char* mod_name_str = trimWS(fields[0]);
        char* offset_str   = trimWS(fields[1]);
        char* orig_str     = trimWS(fields[2]);
        char* value_str    = trimWS(fields[3]);
        char* type_str     = trimWS(fields[4]);

        /* Check if this line's module matches the current module */
        int is_wildcard = (strcmp(mod_name_str, "*") == 0 || *mod_name_str == '\0');

        if (mod != NULL) {
            /* Module-specific application: match module name or wildcard */
            if (!is_wildcard && strcmp(mod->modname, mod_name_str) != 0)
                continue;
        } else {
            /* Game-ID-level application: only wildcards */
            if (!is_wildcard)
                continue;
        }

        /* Build patch entry */
        FpsPatchEntry entry;
        entry.offset     = parseHex(offset_str);
        entry.original   = parseHex(orig_str);
        entry.patch_value = parseHex(value_str);
        entry.type       = parsePatchType(type_str);
        entry.pad[0] = entry.pad[1] = entry.pad[2] = 0;

        /* All patch types need a module reference — address-based for
         * text_addr, HOOK_IMPORT for import table walking.  Skip if
         * mod is NULL (game-ID-level patches with wildcard module). */
        if (mod == NULL)
            continue;

        applied += applySinglePatch(mod, &entry);
    }

    oe_free(buf);
    return applied;
}

/* ================================================================== */
/*  Public API                                                         */
/* ================================================================== */

void applyFpsPatchesByModule(SceModule* mod, const char* gameid)
{
    if (!mod || !gameid || gameid[0] == '\0')
        return;

    int applied = 0;

    /* 1. Check built-in database */
    for (int i = 0; i < (int)NELEMS(builtin_patches); i++) {
        const FpsPatchSet* ps = &builtin_patches[i];
        if (strcasecmp(ps->game_id, gameid) != 0)
            continue;
        if (ps->mod_name == NULL)
            continue; /* game-ID-only sets handled by applyFpsPatchesByGameId */
        if (strcmp(ps->mod_name, mod->modname) != 0)
            continue;

        applied += applyPatchSet(mod, ps->patches, ps->patch_count);
    }

    /* 2. Check file-based patches */
    applied += loadAndApplyFilePatches(gameid, mod);

    /* Note: caller (gamefix.c applyFixesByModule) flushes the cache
     * unconditionally after all fixes, so we don't flush here to
     * avoid a redundant dcache writeback + icache invalidate. */
}

static SceModule* findGameMainModule(void)
{
    SceUID mod_ids[64];
    int count = 0;

    if (sceKernelGetModuleIdList(mod_ids, sizeof(mod_ids), &count) < 0)
        return NULL;

    for (int i = 0; i < count && i < 64; i++) {
        SceModule* mod = (SceModule*)sceKernelFindModuleByUID(mod_ids[i]);
        if (mod && !IS_KERNEL_ADDR(mod->text_addr) && mod->text_addr >= 0x08804000) {
            return mod;
        }
    }
    return NULL;
}

void applyFpsPatchesByGameId(const char* gameid)
{
    if (!gameid || gameid[0] == '\0')
        return;

    int applied = 0;
    SceModule* mainmod = findGameMainModule();

    /* Check built-in database for game-ID-only entries (mod_name == NULL) */
    if (mainmod != NULL) {
        for (int i = 0; i < (int)NELEMS(builtin_patches); i++) {
            const FpsPatchSet* ps = &builtin_patches[i];
            if (strcasecmp(ps->game_id, gameid) != 0)
                continue;
            if (ps->mod_name != NULL)
                continue; /* Module-specific sets handled by applyFpsPatchesByModule */

            applied += applyPatchSet(mainmod, ps->patches, ps->patch_count);
        }
    }

    /* File-based game-ID-level patches (wildcard module) */
    applied += loadAndApplyFilePatches(gameid, mainmod);

    if (applied > 0) {
        sctrlFlushCache();
    }
}
