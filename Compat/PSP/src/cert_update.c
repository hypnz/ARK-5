/*
 * cert_update.c - Root CA certificate update for PSP
 *
 * Part of ARK-5 Custom Firmware
 *
 * Architecture overview:
 *
 *   The PSP shipped with VeriSign root CA certificates that expired
 *   around 2008.  Modern HTTPS sites use certificates signed by
 *   newer CAs (Let's Encrypt, DigiCert, Google Trust Services, etc.)
 *   that the PSP has never heard of, causing SSL handshake failures.
 *
 *   This module hooks sceIoOpen in the sceSSL_Library's import table
 *   so that when the firmware tries to read a certificate file from
 *   flash0:/DATA/CERT/, we first check for an updated copy in the
 *   ARK data directory (ms0:/PSP/SAVEDATA/ARK_01234/certs/).
 *
 *   If an updated cert exists on the memory stick, it is served
 *   instead of the expired flash0 copy.  If not, the original
 *   flash0 file is opened normally.
 *
 *   This approach:
 *   - Uses the firmware's own certificate parser (no external libs)
 *   - Only intercepts file opens in the SSL module (not system-wide)
 *   - Falls through safely to original behavior on any failure
 *   - Is consistent with ARK-5's existing IO hooking patterns
 *     (see Stargate/src/nodrm_patch.c for the DRM IO hooks)
 *
 * Anti-brick protections at every stage:
 *   1. Module pointer validation (NULL, text_addr, text_size)
 *   2. Import stub signature check (MIPS J+NOP pattern)
 *   3. Only patches sceIoOpen import in SSL module (not global)
 *   4. Original function pointer saved and validated before each call
 *   5. If redirect file doesn't exist, original path used
 *   6. Mode bounds clamping — invalid values become OFF
 */

#include <stdio.h>
#include <string.h>
#include <pspsdk.h>
#include <pspiofilemgr.h>
#include <psputilsforkernel.h>

#include <systemctrl.h>
#include <systemctrl_se.h>
#include <systemctrl_ark.h>
#include <cfwmacros.h>

#include "cert_update.h"

/* ------------------------------------------------------------------ */
/*  Module state                                                      */
/* ------------------------------------------------------------------ */
static int g_cert_status = 0;       /* 0=inactive, >0=hooks installed  */
static int g_cert_mode = 0;         /* validated mode value             */

/* Original sceIoOpen function pointer (saved before hooking) */
static int (*g_orig_IoOpen)(const char *, int, int) = NULL;

/* ARK cert directory path (built at init from ark_config) */
static char g_cert_dir[CERT_PATH_MAX];
static int  g_cert_dir_len = 0;     /* cached strlen of g_cert_dir     */

/* Import from systemctrl for ARK config (pointer in pspcompat) */
extern ARKConfig* ark_config;

/* ------------------------------------------------------------------ */
/*  Anti-brick: module validation                                     */
/* ------------------------------------------------------------------ */

/**
 * Validate a module pointer for safe patching.
 *
 * @param mod       Module descriptor pointer
 * @param min_text  Minimum expected text segment size
 * @return 1 if safe to patch, 0 if validation fails
 */
static int validate_module(SceModule *mod, u32 min_text)
{
    /* NULL pointer check */
    if (mod == NULL)
        return 0;

    /* text_addr must be in a valid memory range */
    if (mod->text_addr == 0 || mod->text_addr < 0x08800000)
        return 0;

    /* text_size must meet minimum threshold */
    if (mod->text_size < min_text)
        return 0;

    return 1;
}

/**
 * Validate cert mode — clamp to valid range.
 *
 * @param mode  Raw mode value from settings
 * @return Validated mode (CERT_MODE_OFF if invalid)
 */
static int validate_cert_mode(int mode)
{
    if (mode < CERT_MODE_OFF || mode > CERT_MODE_MAX)
        return CERT_MODE_OFF;
    return mode;
}

/* ------------------------------------------------------------------ */
/*  Hooked sceIoOpen — certificate path redirection                   */
/* ------------------------------------------------------------------ */

/**
 * Our sceIoOpen hook for the SSL module.
 *
 * When the SSL module tries to open a file from flash0:/DATA/CERT/,
 * we first check if an updated certificate exists in the ARK cert
 * directory on the memory stick.  If it does, we open that instead.
 *
 * For all other paths, or if our redirect fails, we pass through
 * to the original sceIoOpen.
 */
static int cert_IoOpen_hook(const char *file, int flag, int mode)
{
    /* Safety: original function must be valid */
    if (g_orig_IoOpen == NULL)
        return -1;

    /* Only intercept if cert update is active */
    if (g_cert_mode != CERT_MODE_ON || g_cert_dir_len == 0)
        return g_orig_IoOpen(file, flag, mode);

    /* Check if this is a flash0 cert file access */
    if (file != NULL &&
        strncmp(file, FLASH0_CERT_PATH, FLASH0_CERT_PATH_LEN) == 0)
    {
        /* Extract the filename portion after flash0:/DATA/CERT/ */
        const char *cert_filename = file + FLASH0_CERT_PATH_LEN;

        /* Sanity check: filename must not be empty or too long */
        int fn_len = strlen(cert_filename);
        if (fn_len > 0 && fn_len < 64)
        {
            /* Build redirect path: <ark_cert_dir>/<filename> */
            char redirect_path[CERT_PATH_MAX];
            int total_len = g_cert_dir_len + fn_len;

            if (total_len < CERT_PATH_MAX - 1)
            {
                memcpy(redirect_path, g_cert_dir, g_cert_dir_len);
                memcpy(redirect_path + g_cert_dir_len, cert_filename, fn_len);
                redirect_path[total_len] = '\0';

                /* Try opening the redirect file first */
                int fd = g_orig_IoOpen(redirect_path, flag, mode);
                if (fd >= 0)
                {
                    /* Success — serve the updated cert */
                    return fd;
                }
                /* Redirect file doesn't exist — fall through to
                 * original flash0 path below */
            }
        }
    }

    /* Default: open the original path */
    return g_orig_IoOpen(file, flag, mode);
}

/* ------------------------------------------------------------------ */
/*  Hook installation using NID-based import patching                 */
/* ------------------------------------------------------------------ */

/**
 * Find and hook the sceIoOpen import in a module.
 *
 * Uses ARK-5's sctrlFindImportByNID to locate the import stub,
 * then overwrites it with a jump to our hook function.
 *
 * @param mod_name  Name of the module to hook
 * @return 1 if hook installed, 0 if failed (safe fallback)
 */
static int hook_io_open_in_module(SceModule *mod)
{
    if (mod == NULL)
        return 0;

    /* Find the sceIoOpen import stub in the target module */
    u32 import_addr = sctrlFindImportByNID(
        mod,                 /* module to search */
        "IoFileMgrForUser",  /* library name */
        NID_sceIoOpen        /* NID for sceIoOpen */
    );

    if (import_addr == 0)
        return 0;

    /* Anti-brick: verify this looks like a MIPS jump stub.
     *
     * PSP import stubs are:
     *   addr+0: J <target>    (opcode 0x08xxxxxx)
     *   addr+4: NOP           (0x00000000)
     *
     * Or a modified stub:
     *   addr+0: J <target>    (opcode 0x08xxxxxx)
     *   addr+4: <delay slot>
     *
     * The J instruction has opcode field 0x08 in bits [31:26].
     */
    u32 stub_instr = _lw(import_addr);
    u32 opcode = (stub_instr >> 26) & 0x3F;

    if (opcode != 0x02)  /* J opcode = 000010 = 0x02 */
        return 0;

    /* Save the original function pointer.
     * Extract target from J instruction:
     *   target = (instr & 0x03FFFFFF) << 2 | (PC & 0xF0000000)
     * But simpler: just call through the original address. */
    if (g_orig_IoOpen == NULL)
    {
        /* Reconstruct the original function address from J target */
        u32 j_target = (stub_instr & 0x03FFFFFF) << 2;
        j_target |= (import_addr & 0xF0000000);
        g_orig_IoOpen = (int (*)(const char *, int, int))j_target;
    }

    /* Overwrite the import stub with a jump to our hook */
    REDIRECT_FUNCTION(import_addr, cert_IoOpen_hook);

    return 1;
}

/* ------------------------------------------------------------------ */
/*  Public API                                                        */
/* ------------------------------------------------------------------ */

void patchCertUpdate(SceModule *ssl_mod, SceModule *http_mod, int mode)
{
    int hooks = 0;

    /* Validate and clamp mode */
    g_cert_mode = validate_cert_mode(mode);
    if (g_cert_mode == CERT_MODE_OFF)
    {
        g_cert_status = 0;
        return;
    }

    /* Validate modules before touching anything */
    if (!validate_module(ssl_mod, CERT_SSL_MIN_TEXT_SIZE))
    {
        g_cert_status = -1;
        return;
    }

    /* Build the ARK cert directory path */
    if (ark_config == NULL)
    {
        g_cert_status = -3;
        return;
    }
    int arkpath_len = strlen(ark_config->arkpath);
    int subdir_len = strlen(ARK_CERT_SUBDIR);

    if (arkpath_len + subdir_len >= CERT_PATH_MAX - 64)
    {
        /* Path too long — can't build redirect paths safely */
        g_cert_status = -2;
        return;
    }

    memcpy(g_cert_dir, ark_config->arkpath, arkpath_len);
    memcpy(g_cert_dir + arkpath_len, ARK_CERT_SUBDIR, subdir_len);
    g_cert_dir[arkpath_len + subdir_len] = '\0';
    g_cert_dir_len = arkpath_len + subdir_len;

    /* Note: We don't verify the cert directory exists here because
     * sceIoDopen may not be available in kernel mode on all firmware
     * versions.  Instead, the IO hook itself gracefully falls through
     * to the original flash0 path when our redirect file doesn't
     * exist.  This is safe and self-correcting: when the user places
     * cert files in the directory, they take effect on next boot. */

    /* Hook sceIoOpen in sceSSL_Library's imports.
     * This catches cert file reads from the SSL module. */
    if (hook_io_open_in_module(ssl_mod))
        hooks++;

    /* Also hook in sceHTTP_Library if it has its own sceIoOpen import.
     * Some firmware versions load certs from HTTP module directly. */
    if (http_mod != NULL &&
        validate_module(http_mod, CERT_HTTP_MIN_TEXT_SIZE))
    {
        /* Save original before potentially overwriting from second module */
        int (*saved_orig)(const char *, int, int) = g_orig_IoOpen;

        if (hook_io_open_in_module(http_mod))
            hooks++;
        else
            g_orig_IoOpen = saved_orig;  /* restore if second hook failed */
    }

    g_cert_status = hooks;
}

void cert_update_cleanup(void)
{
    /* Note: We can't safely unhook because other code may have
     * chained after us.  Just disable the redirect logic. */
    g_cert_mode = CERT_MODE_OFF;
    g_cert_dir_len = 0;
    g_cert_status = 0;
}

int cert_update_get_status(void)
{
    return g_cert_status;
}
