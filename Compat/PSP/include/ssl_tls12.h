/*
 * ssl_tls12.h - TLS 1.2/1.3 support for PSP via binary patching
 *
 * Part of ARK-5 Custom Firmware
 *
 * The PSP's native sceSsl module only supports SSL 3.0 / TLS 1.0 with
 * RC4/3DES cipher suites.  Modern servers require TLS 1.2 minimum.
 *
 * This module patches the sceSSL_Library at load time to upgrade TLS
 * version bytes and cipher suite lists directly in the firmware binary.
 * No external TLS library is linked — this runs entirely in kernel space
 * alongside the other pspcompat patches.
 *
 * Anti-brick protections:
 *   - Module text segment validation before any patching
 *   - MIPS instruction signature verification at target offsets
 *   - Pattern matching before byte replacement (never blind writes)
 *   - Mode value clamping to valid range
 *   - All failures fall through to firmware TLS 1.0 (never bricks)
 *   - Patches are session-only; original firmware reloads on boot
 */

#ifndef __SSL_TLS12_H__
#define __SSL_TLS12_H__

#include <pspmoduleinfo.h>
#include <pspsdk.h>

/* ------------------------------------------------------------------ */
/*  SSL mode constants (stored in SEConfigARK.ssl)                    */
/* ------------------------------------------------------------------ */
#define SSL_MODE_OFF        0   /* Firmware TLS 1.0 (original behaviour)   */
#define SSL_MODE_TLS12      1   /* Patch to TLS 1.2 version + AES suites  */
#define SSL_MODE_TLS13      2   /* Patch to TLS 1.3 version + AES suites  */
#define SSL_MODE_MAX        2

/* ------------------------------------------------------------------ */
/*  Anti-brick: validation constants for sceSSL_Library               */
/* ------------------------------------------------------------------ */

/* Minimum text segment size — reject suspiciously small modules */
#define SSL_PATCH_MIN_TEXT_SIZE     0x8000

/* Minimum text segment size for sceHTTP_Library */
#define HTTP_PATCH_MIN_TEXT_SIZE    0x10000

/*
 * Signature offsets and expected values for sceSSL_Library
 *
 * These are MIPS instruction signatures at known offsets in the
 * SSL module's text segment.  They must be verified BEFORE any
 * patching to ensure we are looking at the expected module binary.
 *
 * The signatures use a mask to match the opcode + register fields
 * while ignoring immediate values that may vary between FW versions.
 *
 * NOTE: These offsets are for FW 6.60/6.61 and must be validated
 * on real hardware.  If verification fails, patching is skipped
 * and the original TLS 1.0 stack remains active (safe fallback).
 */
#define SSL_SIG_MASK            0xFFFF0000

/*
 * sceSSL_Library signature points (FW 6.60/6.61)
 * Offset 1: near sceSslInit entry — expect LUI instruction
 * Offset 2: near handshake setup  — expect ADDIU instruction
 */
#define SSL_SIG_OFFSET_1        0x0100
#define SSL_SIG_EXPECT_1        0x3C040000  /* lui $a0, ... */
#define SSL_SIG_OFFSET_2        0x0200
#define SSL_SIG_EXPECT_2        0x27BD0000  /* addiu $sp, $sp, ... */

/*
 * sceHTTP_Library signature points (FW 6.60/6.61)
 * Offset 1: near sceHttpsInit — expect LUI
 * Offset 2: near connection setup — expect ADDIU $sp
 */
#define HTTP_SIG_OFFSET_1       0x0400
#define HTTP_SIG_EXPECT_1       0x3C040000  /* lui $a0, ... */
#define HTTP_SIG_OFFSET_2       0x0800
#define HTTP_SIG_EXPECT_2       0x27BD0000  /* addiu $sp, $sp, ... */

/* ------------------------------------------------------------------ */
/*  Public API                                                        */
/* ------------------------------------------------------------------ */

/*
 * patchSceNetSsl - Patch the SSL module for TLS 1.2/1.3 support
 *
 * @param ssl_mod   Loaded sceSSL_Library module, or NULL
 * @param http_mod  Loaded sceHTTP_Library module (reserved, can be NULL)
 * @param ssl_mode  One of SSL_MODE_* constants
 *
 * Returns:
 *    0  success — binary patches applied
 *   -1  validation failed or no patches found (safe fallback)
 *
 * Anti-brick: On ANY failure, the original firmware SSL remains
 * active.  The PSP will still work with TLS 1.0 sites.  No
 * bytes are modified until all validations pass, and unmatched
 * patterns are safely skipped.
 */
int patchSceNetSsl(SceModule *ssl_mod, SceModule *http_mod, int ssl_mode);

/*
 * ssl_tls12_cleanup - Reset module state
 *
 * Called during module unload or mode change.
 * Safe to call even if patching never succeeded.
 *
 * Note: binary patches persist until reboot since the SSL module
 * stays loaded.  On next boot, original firmware is loaded fresh.
 */
void ssl_tls12_cleanup(void);

/*
 * ssl_tls12_get_status - Query current SSL patch status
 *
 * Returns:
 *   0 = not patched / using firmware TLS 1.0
 *   1 = patched to TLS 1.2
 *   2 = patched to TLS 1.3
 *  <0 = patch attempt failed (error code)
 */
int ssl_tls12_get_status(void);

#endif /* __SSL_TLS12_H__ */
