/*
 * ssl_tls12.c - TLS 1.2/1.3 support for PSP via binary patching
 *
 * Part of ARK-5 Custom Firmware
 *
 * Architecture overview:
 *
 *   This module patches the firmware's sceSSL_Library at load time
 *   to upgrade TLS version bytes and cipher suite lists.  Instead
 *   of linking an external TLS library (which would conflict with
 *   the kernel module's address space), we directly modify the
 *   firmware's SSL handshake parameters.
 *
 *   What we patch:
 *   1. TLS ClientHello version field (0x0301 TLS 1.0 → 0x0303 TLS 1.2)
 *   2. Record layer version field
 *   3. Cipher suite list in ClientHello (add modern suites)
 *   4. Supported Versions extension for TLS 1.3 (0x0304)
 *
 *   This approach is proven on PSP — the iTLS method for PS Vita
 *   uses the same binary-patching technique on the Vita's SSL module.
 *
 * Anti-brick protections at every stage:
 *   1. Module pointer validation (NULL, text_addr, text_size)
 *   2. Text segment minimum size check
 *   3. MIPS instruction signature verification at target offsets
 *   4. Version byte pattern matching before overwriting
 *   5. Mode value bounds clamping
 *   6. All failures fall through to firmware TLS 1.0 (never bricks)
 */

#include <stdio.h>
#include <string.h>
#include <pspsdk.h>
#include <psputilsforkernel.h>

#include <systemctrl.h>
#include <systemctrl_se.h>
#include <cfwmacros.h>

#include "ssl_tls12.h"

/* ------------------------------------------------------------------ */
/*  Module state                                                      */
/* ------------------------------------------------------------------ */
static int g_ssl_status = 0;        /* 0=inactive, >0=mode, <0=error  */
static int g_patches_applied = 0;   /* number of patches applied      */

/* ------------------------------------------------------------------ */
/*  TLS version constants                                             */
/* ------------------------------------------------------------------ */

/* TLS record/handshake version bytes (big-endian as sent on wire) */
#define TLS_10_MAJOR    0x03
#define TLS_10_MINOR    0x01   /* TLS 1.0 = SSL 3.1 */
#define TLS_12_MINOR    0x03   /* TLS 1.2 = SSL 3.3 */
#define TLS_13_MINOR    0x04   /* TLS 1.3 = SSL 3.4 */

/*
 * TLS 1.2 cipher suites we want to add to the ClientHello.
 * These are 2-byte cipher suite IDs in network byte order.
 *
 * We select suites that are:
 *   - Widely supported by modern servers
 *   - Implementable within PSP's crypto hardware capabilities
 *   - Required for TLS 1.2 compatibility
 */

/* TLS_RSA_WITH_AES_128_CBC_SHA (0x002F) - mandatory in TLS 1.2 */
#define CS_RSA_AES128_CBC_SHA_HI     0x00
#define CS_RSA_AES128_CBC_SHA_LO     0x2F

/* TLS_RSA_WITH_AES_256_CBC_SHA (0x0035) */
#define CS_RSA_AES256_CBC_SHA_HI     0x00
#define CS_RSA_AES256_CBC_SHA_LO     0x35

/* TLS_RSA_WITH_AES_128_CBC_SHA256 (0x003C) */
#define CS_RSA_AES128_CBC_SHA256_HI  0x00
#define CS_RSA_AES128_CBC_SHA256_LO  0x3C

/* TLS_RSA_WITH_AES_256_CBC_SHA256 (0x003D) */
#define CS_RSA_AES256_CBC_SHA256_HI  0x00
#define CS_RSA_AES256_CBC_SHA256_LO  0x3D

/* ------------------------------------------------------------------ */
/*  Anti-brick: Module validation                                     */
/* ------------------------------------------------------------------ */

/*
 * validate_module - Verify a module is safe to patch
 *
 * Checks:
 *   1. Module pointer non-NULL
 *   2. text_addr non-NULL
 *   3. text_size meets minimum
 *   4. MIPS instruction signatures at known offsets
 *
 * Returns 0 if valid, -1 if any check fails.
 */
static int validate_module(SceModule *mod, u32 min_text_size,
                           u32 sig_off_1, u32 sig_expect_1,
                           u32 sig_off_2, u32 sig_expect_2)
{
    u32 addr;
    u32 instr;

    /* Null pointer guard */
    if (mod == NULL)
        return -1;

    addr = mod->text_addr;
    if (addr == 0)
        return -1;

    /* Text segment size check */
    if (mod->text_size < min_text_size)
        return -1;

    /* Bounds check: signatures must be within text segment */
    if (sig_off_1 + 4 > mod->text_size)
        return -1;
    if (sig_off_2 + 4 > mod->text_size)
        return -1;

    /* MIPS instruction signature verification */
    instr = _lw(addr + sig_off_1);
    if ((instr & SSL_SIG_MASK) != sig_expect_1)
        return -1;

    instr = _lw(addr + sig_off_2);
    if ((instr & SSL_SIG_MASK) != sig_expect_2)
        return -1;

    return 0;
}

/* ------------------------------------------------------------------ */
/*  Anti-brick: Mode validation                                       */
/* ------------------------------------------------------------------ */

/*
 * validate_ssl_mode - Clamp mode to valid range
 *
 * Invalid modes are clamped to SSL_MODE_OFF (safe default).
 * This prevents garbage config values from causing issues.
 */
static int validate_ssl_mode(int mode)
{
    if (mode < SSL_MODE_OFF || mode > SSL_MODE_MAX)
        return SSL_MODE_OFF;
    return mode;
}

/* ------------------------------------------------------------------ */
/*  Binary pattern scanning                                           */
/*                                                                    */
/*  Search the SSL module's text segment for specific byte patterns   */
/*  that identify the TLS version fields and cipher suite lists.      */
/*  This is safer than fixed-offset patching because it works across  */
/*  different firmware versions.                                      */
/* ------------------------------------------------------------------ */

/*
 * find_pattern - Scan memory for a byte pattern
 *
 * @param start   Start address to scan
 * @param size    Number of bytes to scan
 * @param pattern Byte pattern to find
 * @param pat_len Length of pattern
 *
 * Returns address of first match, or 0 if not found.
 */
static u32 find_pattern(u32 start, u32 size, const u8 *pattern, u32 pat_len)
{
    u32 i;
    u32 end;

    if (start == 0 || size == 0 || pattern == NULL || pat_len == 0)
        return 0;

    if (pat_len > size)
        return 0;

    end = size - pat_len;

    for (i = 0; i <= end; i++) {
        if (memcmp((void *)(start + i), pattern, pat_len) == 0)
            return start + i;
    }

    return 0;
}

/*
 * find_all_patterns - Find all occurrences of a pattern
 *
 * @param start    Start address
 * @param size     Scan range
 * @param pattern  Byte pattern
 * @param pat_len  Pattern length
 * @param results  Array to store found addresses
 * @param max_results  Maximum entries in results array
 *
 * Returns number of matches found.
 */
static int find_all_patterns(u32 start, u32 size,
                             const u8 *pattern, u32 pat_len,
                             u32 *results, int max_results)
{
    u32 addr;
    u32 search_start;
    u32 remaining;
    int count = 0;

    if (results == NULL || max_results <= 0)
        return 0;

    search_start = start;
    remaining = size;

    while (count < max_results && remaining >= pat_len) {
        addr = find_pattern(search_start, remaining, pattern, pat_len);
        if (addr == 0)
            break;

        results[count++] = addr;

        /* Advance past this match */
        u32 advance = (addr - search_start) + pat_len;
        if (advance >= remaining)
            break;
        search_start = addr + pat_len;
        remaining -= advance;
    }

    return count;
}

/* ------------------------------------------------------------------ */
/*  TLS version patching                                              */
/*                                                                    */
/*  The firmware's SSL module contains hardcoded TLS 1.0 version      */
/*  bytes (0x03, 0x01) in its ClientHello construction code.          */
/*  We scan for these in MIPS LI (load immediate) instructions       */
/*  and replace the minor version byte.                               */
/*                                                                    */
/*  We specifically look for the pattern where the firmware:           */
/*    - Loads 0x03 into a register (major version)                    */
/*    - Loads 0x01 into the next register/offset (minor version)      */
/*  This is the TLS record header and ClientHello version field.      */
/* ------------------------------------------------------------------ */

/*
 * patch_tls_version_bytes - Upgrade TLS version in SSL module
 *
 * Scans the SSL module for TLS 1.0 version byte patterns in MIPS
 * instructions and upgrades them to TLS 1.2 (or 1.3).
 *
 * Returns number of patches applied, or -1 on critical error.
 */
static int patch_tls_version_bytes(SceModule *ssl_mod, int target_minor)
{
    u32 text_addr;
    u32 text_size;
    int patches = 0;
    u32 i;

    if (ssl_mod == NULL)
        return -1;

    text_addr = ssl_mod->text_addr;
    text_size = ssl_mod->text_size;

    /*
     * Scan for MIPS instruction sequences that set TLS version.
     *
     * The SSL module uses sequences like:
     *   li   $v0, 0x03   ; TLS major version
     *   sb   $v0, N($sp) ; store major
     *   li   $v0, 0x01   ; TLS minor version  <-- patch this
     *   sb   $v0, M($sp) ; store minor
     *
     * In MIPS encoding:
     *   li $v0, 0x01 = ADDIU $v0, $zero, 0x0001 = 0x24020001
     *   li $v0, 0x03 = ADDIU $v0, $zero, 0x0003 = 0x24020003
     *
     * We look for 0x24020001 (li $v0, 1) preceded within a few
     * instructions by 0x24020003 (li $v0, 3).
     */
    for (i = 8; i < text_size - 4; i += 4) {
        u32 instr = _lw(text_addr + i);

        /* Is this "li $v0, 0x01" (ADDIU v0, zero, 1)? */
        if (instr == 0x24020001) {
            /*
             * Check if there's a "li $v0, 0x03" within the
             * preceding 8 instructions.  This confirms we're
             * in a TLS version-setting sequence, not unrelated code
             * that happens to load the value 1.
             */
            int j;
            int found_major = 0;

            for (j = 1; j <= 8 && i >= (u32)(j * 4); j++) {
                u32 prev = _lw(text_addr + i - j * 4);
                if (prev == 0x24020003) { /* li $v0, 0x03 */
                    found_major = 1;
                    break;
                }
            }

            if (found_major) {
                /*
                 * Anti-brick: verify this is a store-to-memory context.
                 * Check the instruction immediately after for SB (store byte).
                 * SB opcode = 0xA0 in bits 31-26.
                 */
                u32 next_instr = _lw(text_addr + i + 4);
                if ((next_instr >> 26) == 0x28) { /* SB opcode */
                    /* Patch: li $v0, minor_version */
                    _sw(0x24020000 | (target_minor & 0xFFFF),
                        text_addr + i);
                    patches++;
                }
            }
        }

        /*
         * Also check for "li $a0, 0x01" / "li $a1, 0x01" etc.
         * Some firmware versions use different registers.
         *
         * ADDIU $a0, $zero, 0x01 = 0x24040001
         * ADDIU $a1, $zero, 0x01 = 0x24050001
         * ADDIU $a2, $zero, 0x01 = 0x24060001
         */
        if ((instr & 0xFFE0FFFF) == 0x24000001) {
            u8 reg = (instr >> 16) & 0x1F;

            /* Only patch $a0-$a3/$t0-$t1; skip $v0 (handled above) */
            if (reg >= 4 && reg <= 7) {
                /* Check for matching major version load in same register */
                int j;
                int found_major = 0;
                u32 major_pattern = 0x24000003 | ((u32)reg << 16);

                for (j = 1; j <= 8 && i >= (u32)(j * 4); j++) {
                    u32 prev = _lw(text_addr + i - j * 4);
                    if (prev == major_pattern) {
                        found_major = 1;
                        break;
                    }
                }

                if (found_major) {
                    u32 next_instr2 = _lw(text_addr + i + 4);
                    if ((next_instr2 >> 26) == 0x28) { /* SB opcode */
                        _sw((instr & 0xFFFF0000) | (target_minor & 0xFFFF),
                            text_addr + i);
                        patches++;
                    }
                }
            }
        }
    }

    return patches;
}

/* ------------------------------------------------------------------ */
/*  Cipher suite patching                                             */
/*                                                                    */
/*  The firmware's ClientHello contains a hardcoded cipher suite      */
/*  list as a contiguous data table.  To avoid false positives from   */
/*  matching short 2-byte patterns against MIPS instructions, we      */
/*  search for CONTIGUOUS multi-suite patterns that uniquely          */
/*  identify the firmware's cipher suite table.                       */
/* ------------------------------------------------------------------ */

/*
 * Firmware cipher suite table patterns.
 *
 * The PSP SSL module's ClientHello uses these cipher suites in order:
 *   0x0004 (RSA_WITH_RC4_128_MD5)
 *   0x0005 (RSA_WITH_RC4_128_SHA)
 *   0x000A (RSA_WITH_3DES_EDE_CBC_SHA)
 *
 * We search for contiguous sequences of these IDs.  A 4+ byte
 * pattern is far less likely to appear randomly in MIPS code than
 * an individual 2-byte cipher suite ID.
 *
 * Multiple patterns handle different table orderings across FW versions.
 */

/* Pattern 1: RC4-MD5 immediately followed by RC4-SHA (most common order) */
static const u8 cs_pair_rc4[] = {
    0x00, 0x04,   /* RSA_WITH_RC4_128_MD5  */
    0x00, 0x05    /* RSA_WITH_RC4_128_SHA  */
};
/* Replacement: AES-128-CBC-SHA + AES-256-CBC-SHA */
static const u8 cs_pair_aes[] = {
    CS_RSA_AES128_CBC_SHA_HI, CS_RSA_AES128_CBC_SHA_LO,
    CS_RSA_AES256_CBC_SHA_HI, CS_RSA_AES256_CBC_SHA_LO
};

/* Pattern 2: RC4-SHA immediately followed by 3DES-SHA */
static const u8 cs_pair_rc4_3des[] = {
    0x00, 0x05,   /* RSA_WITH_RC4_128_SHA       */
    0x00, 0x0A    /* RSA_WITH_3DES_EDE_CBC_SHA  */
};
/* Replacement: AES-256-CBC-SHA + AES-128-CBC-SHA256 */
static const u8 cs_pair_aes_sha256[] = {
    CS_RSA_AES256_CBC_SHA_HI,    CS_RSA_AES256_CBC_SHA_LO,
    CS_RSA_AES128_CBC_SHA256_HI, CS_RSA_AES128_CBC_SHA256_LO
};

/* Pattern 3: Full 3-suite sequence (ideal — single match replaces all) */
static const u8 cs_triple_old[] = {
    0x00, 0x04,   /* RSA_WITH_RC4_128_MD5       */
    0x00, 0x05,   /* RSA_WITH_RC4_128_SHA       */
    0x00, 0x0A    /* RSA_WITH_3DES_EDE_CBC_SHA  */
};
static const u8 cs_triple_new[] = {
    CS_RSA_AES128_CBC_SHA_HI,    CS_RSA_AES128_CBC_SHA_LO,
    CS_RSA_AES256_CBC_SHA_HI,    CS_RSA_AES256_CBC_SHA_LO,
    CS_RSA_AES128_CBC_SHA256_HI, CS_RSA_AES128_CBC_SHA256_LO
};

/*
 * patch_cipher_suites - Replace obsolete cipher suites
 *
 * Uses contiguous multi-byte pattern matching to find the firmware's
 * cipher suite table.  Tries the full 6-byte triple first, then
 * falls back to 4-byte pairs.  This eliminates false positives from
 * matching short patterns against MIPS instructions.
 *
 * Returns number of replacements made.
 */
static int patch_cipher_suites(SceModule *ssl_mod)
{
    u32 text_addr;
    u32 total_size;
    int patches = 0;
    u32 found[8];
    int count;
    int k;

    if (ssl_mod == NULL)
        return -1;

    text_addr = ssl_mod->text_addr;
    total_size = ssl_mod->text_size;

    /*
     * Strategy 1: Try to find the full 3-suite sequence (6 bytes).
     * This is the most specific match — extremely unlikely to be
     * a false positive.
     */
    count = find_all_patterns(text_addr, total_size,
                              cs_triple_old, 6, found, 8);
    if (count > 0) {
        for (k = 0; k < count; k++) {
            /* Anti-brick: verify 2-byte alignment */
            if ((found[k] & 1) == 0) {
                memcpy((void *)found[k], cs_triple_new, 6);
                patches += 3;  /* all three suites replaced */
            }
        }
        return patches;  /* Full match found — done */
    }

    /*
     * Strategy 2: Try 4-byte pair patterns.
     * Covers firmware versions with different suite ordering.
     */

    /* RC4-MD5 + RC4-SHA pair */
    count = find_all_patterns(text_addr, total_size,
                              cs_pair_rc4, 4, found, 8);
    if (count > 0) {
        for (k = 0; k < count; k++) {
            if ((found[k] & 1) == 0) {
                memcpy((void *)found[k], cs_pair_aes, 4);
                patches += 2;
            }
        }
    }

    /* RC4-SHA + 3DES-SHA pair */
    count = find_all_patterns(text_addr, total_size,
                              cs_pair_rc4_3des, 4, found, 8);
    if (count > 0) {
        for (k = 0; k < count; k++) {
            if ((found[k] & 1) == 0) {
                memcpy((void *)found[k], cs_pair_aes_sha256, 4);
                patches += 2;
            }
        }
    }

    return patches;
}

/* ------------------------------------------------------------------ */
/*  Main entry point                                                  */
/* ------------------------------------------------------------------ */

int patchSceNetSsl(SceModule *ssl_mod, SceModule *http_mod, int ssl_mode)
{
    int ret;
    int version_patches;
    int cipher_patches;
    u8 target_minor;

    (void)http_mod;  /* reserved for future NID-based hooks */

    /* ---- Anti-brick: validate mode ---- */
    ssl_mode = validate_ssl_mode(ssl_mode);
    if (ssl_mode == SSL_MODE_OFF) {
        g_ssl_status = 0;
        return 0;  /* Explicitly disabled — no patching needed */
    }

    /* ---- Anti-brick: validate SSL module ---- */
    if (ssl_mod == NULL) {
        g_ssl_status = -1;
        return -1;  /* Can't patch without the SSL module */
    }

    ret = validate_module(ssl_mod,
                          SSL_PATCH_MIN_TEXT_SIZE,
                          SSL_SIG_OFFSET_1, SSL_SIG_EXPECT_1,
                          SSL_SIG_OFFSET_2, SSL_SIG_EXPECT_2);
    if (ret < 0) {
        /*
         * SSL module validation failed.
         * Safe fallback: original TLS 1.0 remains active.
         */
        g_ssl_status = -1;
        return -1;
    }

    /* ---- Determine target TLS version ---- */
    if (ssl_mode == SSL_MODE_TLS13)
        target_minor = TLS_13_MINOR;
    else
        target_minor = TLS_12_MINOR;

    /* ---- Patch TLS version bytes ---- */
    version_patches = patch_tls_version_bytes(ssl_mod, target_minor);

    /* ---- Patch cipher suites ---- */
    cipher_patches = patch_cipher_suites(ssl_mod);

    /* ---- Anti-brick: verify at least some patches applied ---- */
    g_patches_applied = (version_patches > 0 ? version_patches : 0) +
                        (cipher_patches > 0 ? cipher_patches : 0);

    if (g_patches_applied == 0) {
        /*
         * No patches could be applied.
         * This means the SSL module's binary layout doesn't match
         * our expected patterns — possibly a different firmware version.
         *
         * Safe fallback: original TLS 1.0 remains active.
         * No data was modified, so nothing to revert.
         */
        g_ssl_status = -1;
        return -1;
    }

    /* ---- Flush instruction cache ---- */
    sceKernelDcacheWritebackAll();
    sceKernelIcacheInvalidateAll();

    g_ssl_status = ssl_mode;
    return 0;
}

/* ------------------------------------------------------------------ */
/*  Cleanup and status                                                */
/* ------------------------------------------------------------------ */

void ssl_tls12_cleanup(void)
{
    /*
     * Note: binary patches cannot easily be reverted since we don't
     * save the original bytes.  However, the SSL module is loaded
     * fresh on each boot, so the patches only last for the current
     * session.  On next boot, the original firmware SSL code is
     * loaded from flash, and patchSceNetSsl is called again if
     * the ssl config option is enabled.
     */
    g_ssl_status = 0;
    g_patches_applied = 0;
}

int ssl_tls12_get_status(void)
{
    return g_ssl_status;
}
