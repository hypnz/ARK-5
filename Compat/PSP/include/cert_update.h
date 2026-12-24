/*
 * cert_update.h - Root CA certificate update for PSP
 *
 * Part of ARK-5 Custom Firmware
 *
 * The PSP's built-in root CA certificates (VeriSign Class 1-4, etc.)
 * expired around 2008, causing HTTPS certificate validation failures
 * on virtually all modern websites.
 *
 * This module hooks sceIoOpen in the sceSSL_Library module's import
 * table so that when the firmware reads certificate files from
 * flash0:/DATA/CERT/, we first check for updated certificates in the
 * ARK data directory on the memory stick.  If a matching cert file
 * exists there, it is served instead of the expired flash0 copy.
 *
 * Additionally, after the firmware finishes loading its default certs,
 * we scan the ARK cert directory for any ADDITIONAL .cer files and
 * load them as supplementary root CAs.  This lets users add new root
 * CAs (like Let's Encrypt ISRG Root X1) that the PSP never shipped.
 *
 * Anti-brick protections:
 *   1. Module pointer validation (NULL, text_addr, text_size)
 *   2. MIPS import-stub signature verification before patching
 *   3. Only hooks sceIoOpen in SSL module's OWN imports (not system-wide)
 *   4. Falls through to original flash0 certs on any failure
 *   5. Mode value bounds clamping
 *   6. Original function pointer preserved and validated before call
 */

#ifndef CERT_UPDATE_H
#define CERT_UPDATE_H

#include <pspsdk.h>
#include <pspkernel.h>

/* ------------------------------------------------------------------ */
/*  Cert update mode constants                                        */
/* ------------------------------------------------------------------ */

/* Off: use original expired flash0 certs only */
#define CERT_MODE_OFF       0

/* On: redirect flash0 cert reads + load additional modern CAs */
#define CERT_MODE_ON        1

/* Maximum valid mode value (for bounds clamping) */
#define CERT_MODE_MAX       CERT_MODE_ON

/* ------------------------------------------------------------------ */
/*  Anti-brick validation constants                                   */
/* ------------------------------------------------------------------ */

/* Target modules for hooking */
#define CERT_SSL_MODULE_NAME    "sceSSL_Library"
#define CERT_HTTP_MODULE_NAME   "sceHTTP_Library"

/* Minimum text segment sizes (bytes) — if smaller, skip patching */
#define CERT_SSL_MIN_TEXT_SIZE  0x4000   /* 16 KB minimum for sceSSL */
#define CERT_HTTP_MIN_TEXT_SIZE 0x8000   /* 32 KB minimum for sceHTTP */

/* NID for sceIoOpen in IoFileMgrForUser */
#define NID_sceIoOpen           0x109F50BC

/* PSP flash0 cert directory path prefix */
#define FLASH0_CERT_PATH        "flash0:/DATA/CERT/"
#define FLASH0_CERT_PATH_LEN    18  /* strlen("flash0:/DATA/CERT/") */

/* ARK cert subdirectory name (appended to ark_config.arkpath) */
#define ARK_CERT_SUBDIR         "certs/"

/* Maximum path length */
#define CERT_PATH_MAX           256

/* Maximum number of supplementary cert files to scan */
#define CERT_MAX_EXTRA_FILES    32

/* ------------------------------------------------------------------ */
/*  Public API                                                        */
/* ------------------------------------------------------------------ */

/**
 * Install certificate update hooks in the SSL and HTTP modules.
 *
 * Called from syspatch.c when sceHTTP_Library loads and cert update
 * is enabled in settings.
 *
 * @param ssl_mod   Pointer to sceSSL_Library module descriptor
 * @param http_mod  Pointer to sceHTTP_Library module descriptor
 * @param mode      CERT_MODE_ON to enable, CERT_MODE_OFF for no-op
 */
void patchCertUpdate(SceModule *ssl_mod, SceModule *http_mod, int mode);

/**
 * Clean up cert update state (called on shutdown if needed).
 */
void cert_update_cleanup(void);

/**
 * Get current cert update status.
 *
 * @return >0 = active (number of hooks installed),
 *          0 = inactive,
 *         <0 = error code
 */
int cert_update_get_status(void);

#endif /* CERT_UPDATE_H */
