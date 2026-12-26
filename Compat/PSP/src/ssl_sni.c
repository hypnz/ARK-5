/*
 * ssl_sni.c - Server Name Indication (SNI) support for PSP TLS
 *
 * Part of ARK-5 Custom Firmware
 *
 * Architecture overview:
 *
 *   Modern HTTPS hosting puts many domains behind one IP address.
 *   The server needs to know which domain the client wants BEFORE
 *   it picks a certificate.  TLS provides this via the SNI extension
 *   in the ClientHello message (RFC 6066).
 *
 *   The PSP's original TLS stack (circa 2005) predates SNI and sends
 *   a ClientHello with no extensions at all.  This module retrofits
 *   SNI by hooking three functions:
 *
 *   1. sceHttpCreateConnection / sceHttpCreateConnectionWithURL
 *      (export hooks via HIJACK_FUNCTION on the HTTP module)
 *      → capture the target hostname when applications open HTTPS
 *
 *   2. sceNetInetSend
 *      (import hook in the SSL/HTTP module's import table)
 *      → intercept outgoing socket data, detect TLS ClientHello
 *        records, and inject the SNI extension before sending
 *
 *   This approach:
 *   - Requires no modifications to application code
 *   - Works with any PSP application that uses the HTTP library
 *   - Only modifies the first ClientHello on each HTTPS connection
 *   - Falls through safely to original behaviour on any failure
 *   - Is consistent with ARK-5's existing hook patterns
 *     (see cert_update.c for the import-hook pattern)
 *
 * Anti-brick protections at every stage:
 *   1. Module pointer + text segment validation
 *   2. Import stub MIPS J-opcode verification before patching
 *   3. Export address validation (non-zero, kernel range) before HIJACK
 *   4. Original function pointers validated before every call
 *   5. ClientHello structure verified before modification
 *   6. All buffer sizes bounds-checked
 *   7. IP addresses excluded from SNI (RFC 6066)
 *   8. Static send buffer avoids heap allocation in hook path
 *   9. All failures fall through to original send (no SNI, no crash)
 */

#include <stdio.h>
#include <string.h>
#include <pspsdk.h>
#include <pspnet_inet.h>
#include <psputilsforkernel.h>

#include <systemctrl.h>
#include <systemctrl_se.h>
#include <cfwmacros.h>

#include "ssl_sni.h"

/* ------------------------------------------------------------------ */
/*  Module state                                                      */
/* ------------------------------------------------------------------ */

/* Hook status: 0=inactive, >0=hooks installed, <0=error */
static int g_sni_status = 0;
static int g_sni_hooks  = 0;

/* Captured hostname for the current HTTPS connection */
static char g_sni_hostname[SNI_MAX_HOSTNAME_LEN + 1];
static int  g_sni_hostname_len = 0;

/* Flag: an HTTPS connection was just created, SNI injection pending */
static volatile int g_sni_active = 0;

/* Buffer for the modified ClientHello (allocated on demand in patchSslSni) */
static u8 *g_send_buf = NULL;

/* Original function pointers */

/* HTTP export hooks — these are HIJACK_FUNCTION trampolines.
 * The actual trampoline buffers are static inside HIJACK_FUNCTION. */
static void *g_orig_CreateConnection    = NULL;
static void *g_orig_CreateConnectionURL = NULL;

/* sceNetInetSend — extracted from import stub J target */
static int (*g_orig_InetSend)(int, const void *, SceSize, int) = NULL;


/* ================================================================== */
/*  Anti-brick: module validation                                     */
/* ================================================================== */

/**
 * Validate a module pointer for safe patching.
 *
 * @param mod       Module descriptor pointer
 * @param min_text  Minimum expected text segment size
 * @return 1 if safe to patch, 0 if validation fails
 */
static int validate_module(SceModule *mod, u32 min_text)
{
    if (mod == NULL)
        return 0;

    if (mod->text_addr == 0 || mod->text_addr < 0x08800000)
        return 0;

    if (mod->text_size < min_text)
        return 0;

    return 1;
}

/**
 * Validate a function address before HIJACK_FUNCTION.
 *
 * @param addr  Address returned by sctrlHENFindFunction
 * @return 1 if valid, 0 if not safe to hook
 */
static int validate_func_addr(u32 addr)
{
    if (addr == 0)
        return 0;

    /* Must be in kernel memory range */
    if (!IS_KERNEL_ADDR(addr))
        return 0;

    return 1;
}


/* ================================================================== */
/*  Hostname utilities                                                */
/* ================================================================== */

/**
 * Check if a hostname is an IP address.
 *
 * RFC 6066: "Literal IPv4 and IPv6 addresses are not permitted
 * in HostName."  We exclude them from SNI injection.
 *
 * @param hostname  The hostname string
 * @param len       Length of hostname
 * @return 1 if IP address, 0 if domain name
 */
static int is_ip_address(const char *hostname, int len)
{
    int i;

    /* IPv6: contains colons (e.g. "2001:db8::1") */
    for (i = 0; i < len; i++) {
        if (hostname[i] == ':')
            return 1;
    }

    /* IPv4: all digits and dots (e.g. "192.168.1.1") */
    for (i = 0; i < len; i++) {
        char c = hostname[i];
        if (c != '.' && (c < '0' || c > '9'))
            return 0;  /* Contains a non-digit/dot → domain name */
    }
    return 1;  /* All digits and dots → IPv4 */
}

/**
 * Store hostname if valid for SNI injection.
 *
 * @param hostname  The hostname string
 * @param len       Length of hostname
 */
static void store_hostname(const char *hostname, int len)
{
    if (len <= 0 || len > SNI_MAX_HOSTNAME_LEN)
        return;

    /* Don't inject SNI for IP addresses (RFC 6066) */
    if (is_ip_address(hostname, len))
        return;

    memcpy(g_sni_hostname, hostname, len);
    g_sni_hostname[len] = '\0';
    g_sni_hostname_len = len;
    g_sni_active = 1;
}

/**
 * Extract hostname from a URL and store it.
 *
 * Parses: "https://example.com:443/path" → "example.com"
 */
static void extract_hostname_from_url(const char *url)
{
    const char *host_start;
    const char *p;
    int len;

    if (url == NULL)
        return;

    /* Skip scheme (look for "://") */
    host_start = url;
    p = strstr(url, "://");
    if (p != NULL)
        host_start = p + 3;

    /* Find end of hostname: port, path, query, or end of string */
    p = host_start;
    len = 0;
    while (*p != '\0' && *p != ':' && *p != '/' && *p != '?'
           && len < SNI_MAX_HOSTNAME_LEN)
    {
        len++;
        p++;
    }

    store_hostname(host_start, len);
}


/* ================================================================== */
/*  Hook functions                                                    */
/* ================================================================== */

/**
 * Hook for sceHttpCreateConnection.
 *
 * Captures the hostname when an HTTPS connection is created.
 * The host parameter contains the target hostname directly.
 *
 * Prototype matches PSP SDK:
 *   int sceHttpCreateConnection(int templateid, char *host,
 *                               char *scheme, unsigned short port,
 *                               int unknown);
 */
static int hook_CreateConnection(int templateid, char *host,
                                 char *scheme, unsigned short port,
                                 int unknown)
{
    int (*orig)(int, char *, char *, unsigned short, int);
    orig = (int (*)(int, char *, char *, unsigned short, int))
           g_orig_CreateConnection;

    /* Capture hostname for HTTPS connections.
     * Check both the port (443 = HTTPS) and the scheme string. */
    if (host != NULL) {
        int is_https = 0;
        if (port == 443)
            is_https = 1;
        else if (scheme != NULL &&
                 (strcmp(scheme, "https") == 0 ||
                  strcmp(scheme, "HTTPS") == 0))
            is_https = 1;

        if (is_https) {
            int len = strlen(host);
            store_hostname(host, len);
        }
    }

    /* Call original function */
    if (orig != NULL)
        return orig(templateid, host, scheme, port, unknown);
    return -1;
}

/**
 * Hook for sceHttpCreateConnectionWithURL.
 *
 * Captures the hostname by parsing it from the URL.
 *
 * Prototype matches PSP SDK:
 *   int sceHttpCreateConnectionWithURL(int templateid,
 *                                      const char *url, int unknown);
 */
static int hook_CreateConnectionURL(int templateid,
                                    const char *url, int unknown)
{
    int (*orig)(int, const char *, int);
    orig = (int (*)(int, const char *, int))g_orig_CreateConnectionURL;

    /* Capture hostname from HTTPS URLs */
    if (url != NULL) {
        if (strncmp(url, "https://", 8) == 0 ||
            strncmp(url, "HTTPS://", 8) == 0)
        {
            extract_hostname_from_url(url);
        }
    }

    /* Call original function */
    if (orig != NULL)
        return orig(templateid, url, unknown);
    return -1;
}


/* ================================================================== */
/*  SNI extension builder                                             */
/* ================================================================== */

/**
 * Build the SNI extension bytes.
 *
 * Extension layout (RFC 6066):
 *   u16 extension_type   = 0x0000 (server_name)
 *   u16 extension_len    = 2 + 1 + 2 + hostname_len
 *   u16 server_name_list_len = 1 + 2 + hostname_len
 *   u8  name_type        = 0x00 (host_name)
 *   u16 host_name_len    = hostname_len
 *   u8  host_name[]      = hostname bytes (ASCII, no NUL)
 *
 * Total bytes written: 9 + hostname_len
 *
 * @param buf       Output buffer
 * @param buf_size  Size of output buffer
 * @param hostname  Hostname string (ASCII)
 * @param host_len  Length of hostname
 * @return Number of bytes written, or -1 on error
 */
static int build_sni_extension(u8 *buf, int buf_size,
                               const char *hostname, int host_len)
{
    int total = 9 + host_len;
    int sni_data_len;
    int sni_list_len;

    if (total > buf_size)
        return -1;
    if (host_len <= 0 || host_len > SNI_MAX_HOSTNAME_LEN)
        return -1;

    sni_data_len = 2 + 1 + 2 + host_len;
    sni_list_len = 1 + 2 + host_len;

    /* Extension type: server_name (0x0000) */
    buf[0] = (u8)((TLS_EXT_SERVER_NAME >> 8) & 0xFF);
    buf[1] = (u8)(TLS_EXT_SERVER_NAME & 0xFF);

    /* Extension data length */
    buf[2] = (u8)((sni_data_len >> 8) & 0xFF);
    buf[3] = (u8)(sni_data_len & 0xFF);

    /* Server name list length */
    buf[4] = (u8)((sni_list_len >> 8) & 0xFF);
    buf[5] = (u8)(sni_list_len & 0xFF);

    /* Name type: host_name (0x00) */
    buf[6] = SNI_NAME_TYPE_HOSTNAME;

    /* Hostname length */
    buf[7] = (u8)((host_len >> 8) & 0xFF);
    buf[8] = (u8)(host_len & 0xFF);

    /* Hostname bytes */
    memcpy(&buf[9], hostname, host_len);

    return total;
}


/* ================================================================== */
/*  ClientHello modification                                          */
/* ================================================================== */

/**
 * Inject SNI extension into a TLS ClientHello record.
 *
 * Parses the ClientHello structure, appends the SNI extension,
 * and updates all length fields.
 *
 * @param orig      Original ClientHello record (complete TLS record)
 * @param orig_len  Length of original record
 * @param out       Output buffer for modified record
 * @param out_size  Size of output buffer
 * @return Length of modified record, or -1 on error
 */
static int inject_sni_into_clienthello(const u8 *orig, int orig_len,
                                       u8 *out, int out_size)
{
    u8 content_type;
    u16 record_len;
    u8 hs_type;
    u32 hs_len;
    int pos;
    u8 sid_len;
    u16 cs_len;
    u8 comp_len;
    int has_extensions;
    u8 sni_ext[SNI_MAX_HOSTNAME_LEN + 16];
    int sni_ext_len;
    int extra_bytes;
    int new_total;
    u16 new_record_len;
    u32 new_hs_len;

    /* ---- Verify TLS record header ---- */

    if (orig_len < SNI_MIN_CLIENTHELLO_LEN)
        return -1;

    content_type = orig[0];
    if (content_type != TLS_CONTENT_HANDSHAKE)
        return -1;

    /* Bytes 1-2: TLS version (0x0301 for TLS 1.0, 0x0303 for 1.2) */
    if (orig[1] != 0x03)
        return -1;  /* Not TLS */

    record_len = ((u16)orig[3] << 8) | (u16)orig[4];

    /* Sanity: record_len should roughly match orig_len - 5 */
    if (record_len + 5 > orig_len)
        return -1;

    /* ---- Verify handshake header ---- */

    if (orig_len < 9)
        return -1;

    hs_type = orig[5];
    if (hs_type != TLS_HS_CLIENT_HELLO)
        return -1;

    hs_len = ((u32)orig[6] << 16) | ((u32)orig[7] << 8) | (u32)orig[8];

    /* ---- Parse ClientHello body to find insertion point ---- */

    pos = 9;  /* Start after record header (5) + handshake header (4) */

    /* Client version: 2 bytes */
    pos += 2;
    if (pos > orig_len) return -1;

    /* Random: 32 bytes */
    pos += 32;
    if (pos > orig_len) return -1;

    /* Session ID: 1 byte length + variable data */
    if (pos >= orig_len) return -1;
    sid_len = orig[pos];
    pos += 1 + sid_len;
    if (pos > orig_len) return -1;

    /* Cipher suites: 2 byte length + variable data */
    if (pos + 2 > orig_len) return -1;
    cs_len = ((u16)orig[pos] << 8) | (u16)orig[pos + 1];
    pos += 2 + cs_len;
    if (pos > orig_len) return -1;

    /* Compression methods: 1 byte count + variable data */
    if (pos >= orig_len) return -1;
    comp_len = orig[pos];
    pos += 1 + comp_len;
    if (pos > orig_len) return -1;

    /* pos now points to where extensions would start (or end of body).
     * Check if there are already extensions by seeing if more data
     * remains in the record. */
    has_extensions = (pos < (int)(5 + record_len));

    /* ---- Build SNI extension ---- */

    sni_ext_len = build_sni_extension(sni_ext, sizeof(sni_ext),
                                      g_sni_hostname,
                                      g_sni_hostname_len);
    if (sni_ext_len < 0)
        return -1;

    /* ---- Calculate new sizes ---- */

    if (has_extensions) {
        /* Extensions already present — prepend SNI to existing list.
         * We only add the extension data; the extensions_length field
         * already exists and needs updating. */
        extra_bytes = sni_ext_len;
    } else {
        /* No extensions — add extensions_length (2 bytes) + SNI */
        extra_bytes = 2 + sni_ext_len;
    }

    new_total = orig_len + extra_bytes;
    if (new_total > out_size)
        return -1;

    /* ---- Assemble modified ClientHello ---- */

    if (has_extensions) {
        u16 existing_ext_len;
        u16 new_ext_len;
        int remaining;

        /* Copy everything up to the extensions_length field */
        memcpy(out, orig, pos);

        /* Read and update extensions length */
        if (pos + 2 > orig_len) return -1;
        existing_ext_len = ((u16)orig[pos] << 8) | (u16)orig[pos + 1];
        new_ext_len = existing_ext_len + (u16)sni_ext_len;

        /* Write updated extensions length */
        out[pos]     = (u8)((new_ext_len >> 8) & 0xFF);
        out[pos + 1] = (u8)(new_ext_len & 0xFF);

        /* Write SNI extension (prepend before existing extensions) */
        memcpy(out + pos + 2, sni_ext, sni_ext_len);

        /* Copy existing extension data after our SNI */
        remaining = orig_len - pos - 2;
        if (remaining > 0)
            memcpy(out + pos + 2 + sni_ext_len, orig + pos + 2,
                   remaining);
    } else {
        int trailing;

        /* Copy original ClientHello body (up to end of compression) */
        memcpy(out, orig, pos);

        /* Write new extensions length (just the SNI extension) */
        out[pos]     = (u8)((sni_ext_len >> 8) & 0xFF);
        out[pos + 1] = (u8)(sni_ext_len & 0xFF);

        /* Write SNI extension */
        memcpy(out + pos + 2, sni_ext, sni_ext_len);

        /* Copy any trailing data after the ClientHello body
         * (e.g. concatenated TLS records in the same send buffer) */
        trailing = orig_len - pos;
        if (trailing > 0)
            memcpy(out + pos + 2 + sni_ext_len, orig + pos, trailing);
    }

    /* ---- Update length fields ---- */

    /* TLS record length (bytes 3-4): 2 bytes, big-endian */
    new_record_len = record_len + (u16)extra_bytes;
    out[3] = (u8)((new_record_len >> 8) & 0xFF);
    out[4] = (u8)(new_record_len & 0xFF);

    /* Handshake length (bytes 6-8): 3 bytes, big-endian */
    new_hs_len = hs_len + (u32)extra_bytes;
    out[6] = (u8)((new_hs_len >> 16) & 0xFF);
    out[7] = (u8)((new_hs_len >> 8) & 0xFF);
    out[8] = (u8)(new_hs_len & 0xFF);

    return new_total;
}


/* ================================================================== */
/*  Network send hook                                                 */
/* ================================================================== */

/**
 * Hook for sceNetInetSend.
 *
 * Intercepts outgoing socket data.  When a TLS ClientHello record
 * is detected and SNI injection is pending (g_sni_active), builds
 * a modified version with the SNI extension and sends that instead.
 *
 * For all other sends, passes through unchanged.
 */
static int hook_InetSend(int s, const void *msg, SceSize len, int flags)
{
    const u8 *data;

    /* Safety: original function must be valid */
    if (g_orig_InetSend == NULL)
        return -1;

    /* Fast path: no SNI pending or buffer too small for ClientHello */
    if (!g_sni_active || g_send_buf == NULL || len < SNI_MIN_CLIENTHELLO_LEN ||
        g_sni_hostname_len <= 0)
    {
        return g_orig_InetSend(s, msg, len, flags);
    }

    data = (const u8 *)msg;

    /* Quick check: TLS Handshake (0x16) + ClientHello (0x01) */
    if (data[0] == TLS_CONTENT_HANDSHAKE &&
        data[1] == 0x03 &&              /* TLS major version */
        data[5] == TLS_HS_CLIENT_HELLO)
    {
        int new_len = inject_sni_into_clienthello(data, (int)len,
                                                  g_send_buf,
                                                  SNI_SEND_BUF_SIZE);

        /* Clear SNI flag — we saw the ClientHello for this connection,
         * whether injection succeeds or not */
        g_sni_active = 0;

        if (new_len > 0) {
            /* Send the modified ClientHello with SNI */
            int sent = g_orig_InetSend(s, g_send_buf,
                                       (SceSize)new_len, flags);

            /* Return the original length on success, so the caller
             * (the SSL library) believes its entire record was sent.
             * The extra SNI bytes are transparent to the caller. */
            if (sent > 0)
                return (int)len;
            return sent;  /* Pass through errors unchanged */
        }
        /* injection failed — fall through to send original unchanged */
    }

    return g_orig_InetSend(s, msg, len, flags);
}


/* ================================================================== */
/*  Hook installation                                                 */
/* ================================================================== */

/**
 * Install send hook via import table patching.
 *
 * Searches for sceNetInetSend in the SSL module's import table first,
 * then in the HTTP module's.  Uses the same proven pattern as
 * cert_update.c: find import stub, verify J opcode, extract target,
 * save original, redirect.
 *
 * @param ssl_mod   sceSSL_Library module
 * @param http_mod  sceHTTP_Library module
 * @return 1 if hook installed, 0 if not found (safe fallback)
 */
static int install_send_hook(SceModule *ssl_mod, SceModule *http_mod)
{
    u32 import_addr = 0;
    u32 stub_instr;
    u32 opcode;
    u32 j_target;

    /* Try sceSSL_Library first — it's the most likely place for
     * the socket send import since it handles TLS record I/O */
    if (ssl_mod != NULL) {
        import_addr = sctrlFindImportByNID(
            ssl_mod, "sceNetInet", NID_sceNetInetSend);
    }

    /* Fallback: try sceHTTP_Library */
    if (import_addr == 0 && http_mod != NULL) {
        import_addr = sctrlFindImportByNID(
            http_mod, "sceNetInet", NID_sceNetInetSend);
    }

    if (import_addr == 0)
        return 0;

    /* Anti-brick: verify this looks like a MIPS J instruction.
     *
     * Import stubs are:
     *   addr+0: J <target>    (opcode bits [31:26] = 000010 = 0x02)
     *   addr+4: NOP or delay slot
     */
    stub_instr = _lw(import_addr);
    opcode = (stub_instr >> 26) & 0x3F;

    if (opcode != 0x02)  /* J opcode = 000010 = 0x02 */
        return 0;

    /* Extract original function address from J instruction:
     *   target = (instr & 0x03FFFFFF) << 2 | (PC & 0xF0000000) */
    j_target = (stub_instr & 0x03FFFFFF) << 2;
    j_target |= (import_addr & 0xF0000000);

    /* Only save the original on first hook — if called again after a
     * module reload, the import stub already points to hook_InetSend,
     * so the extracted J target would be OUR hook, creating an infinite
     * recursion.  Matches the guard pattern in cert_update.c. */
    if (g_orig_InetSend == NULL)
        g_orig_InetSend = (int (*)(int, const void *, SceSize, int))j_target;

    /* Redirect the import to our hook */
    REDIRECT_FUNCTION(import_addr, hook_InetSend);

    return 1;
}

/**
 * Install HTTP connection hooks via HIJACK_FUNCTION on exports.
 *
 * Uses sctrlHENFindFunction to locate the HTTP library's exported
 * functions, then HIJACK_FUNCTION to intercept all calls.  The
 * trampolines allow calling the original functions.
 *
 * @param http_mod  sceHTTP_Library module (for validation only)
 * @return Number of hooks installed (0-2)
 */
static int install_http_hooks(SceModule *http_mod)
{
    int hooks = 0;
    u32 addr;

    /* Hook sceHttpCreateConnection */
    addr = sctrlHENFindFunction("sceHTTP_Library", "sceHttp",
                                NID_sceHttpCreateConnection);
    if (validate_func_addr(addr)) {
        HIJACK_FUNCTION(addr, hook_CreateConnection,
                        g_orig_CreateConnection);
        hooks++;
    }

    /* Hook sceHttpCreateConnectionWithURL */
    addr = sctrlHENFindFunction("sceHTTP_Library", "sceHttp",
                                NID_sceHttpCreateConnectionWithURL);
    if (validate_func_addr(addr)) {
        HIJACK_FUNCTION(addr, hook_CreateConnectionURL,
                        g_orig_CreateConnectionURL);
        hooks++;
    }

    return hooks;
}


/* ================================================================== */
/*  Public API                                                        */
/* ================================================================== */

int patchSslSni(SceModule *ssl_mod, SceModule *http_mod)
{
    int hooks = 0;

    /* Prevent double-hooking on module reload.  HIJACK_FUNCTION reads
     * instructions at the target address to build a trampoline; if
     * called again after patching, it reads the patched J instruction
     * instead of the original code, corrupting the trampoline and
     * creating an infinite loop.  Safe to skip: the existing hooks
     * in the still-loaded SSL module continue to work. */
    if (g_sni_hooks > 0)
        return g_sni_status;

    /* Validate HTTP module — required for hostname hooks */
    if (!validate_module(http_mod, SNI_HTTP_MIN_TEXT_SIZE)) {
        g_sni_status = -1;
        return -1;
    }

    /* SSL module validation is optional — the send hook can be in
     * either module, and we try both. */

    /* Allocate ClientHello rewrite buffer on demand (saves 1 KB P1 BSS when SSL is off) */
    if (g_send_buf == NULL) {
        g_send_buf = (u8 *)oe_malloc(SNI_SEND_BUF_SIZE);
        if (g_send_buf == NULL) {
            g_sni_status = -2;
            return -2;
        }
    }

    /* Step 1: Install HTTP connection hooks (hostname capture) */
    hooks += install_http_hooks(http_mod);

    /* Step 2: Install send hook (ClientHello interception).
     * Only if we got at least one hostname hook — without hostname
     * capture, the send hook has nothing to inject. */
    if (hooks > 0) {
        hooks += install_send_hook(ssl_mod, http_mod);
    }

    /* Flush caches — HIJACK_FUNCTION and REDIRECT_FUNCTION modified
     * code that may be cached by the CPU */
    sceKernelDcacheWritebackAll();
    sceKernelIcacheInvalidateAll();

    g_sni_hooks = hooks;
    g_sni_status = (hooks > 0) ? hooks : 0;

    return g_sni_status;
}

void ssl_sni_cleanup(void)
{
    g_sni_active = 0;
    g_sni_hostname_len = 0;
    g_sni_hostname[0] = '\0';
    g_sni_status = 0;
    g_sni_hooks = 0;
    /* Note: code patches (J instructions) persist until reboot.
     * On next boot, original firmware is loaded fresh. */
}

int ssl_sni_get_status(void)
{
    return g_sni_status;
}
