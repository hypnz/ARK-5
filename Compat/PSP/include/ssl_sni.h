/*
 * ssl_sni.h - Server Name Indication (SNI) support for PSP TLS
 *
 * Part of ARK-5 Custom Firmware
 *
 * SNI (RFC 6066) tells the server which hostname the client is
 * connecting to during the TLS handshake.  Without SNI, shared-hosting
 * HTTPS servers (multiple sites on one IP) cannot choose the right
 * certificate, causing handshake failures.
 *
 * This module hooks the PSP's HTTP and SSL stack to:
 *   1. Capture the target hostname from HTTP connection calls
 *   2. Intercept outgoing TLS ClientHello records at the socket layer
 *   3. Inject the SNI extension before the record is sent
 *
 * Auto-enabled when TLS 1.2/1.3 upgrade is active (ssl mode >= 1).
 *
 * Anti-brick protections:
 *   - Module pointer validation (NULL, text_addr, text_size)
 *   - Import stub signature verification (MIPS J+NOP pattern)
 *   - Export address validation before HIJACK_FUNCTION
 *   - Original function pointers saved and validated before each call
 *   - ClientHello format verified before modification
 *   - All length calculations bounds-checked against buffer sizes
 *   - IP address hostnames excluded (RFC 6066 compliance)
 *   - All failures fall through (no SNI, but no crash or brick)
 *   - Patches are session-only; original firmware reloads on boot
 */

#ifndef __SSL_SNI_H__
#define __SSL_SNI_H__

#include <pspmoduleinfo.h>
#include <pspsdk.h>

/* ------------------------------------------------------------------ */
/*  Constants                                                         */
/* ------------------------------------------------------------------ */

/* Maximum hostname length per RFC 6066 */
#define SNI_MAX_HOSTNAME_LEN    255

/* Send buffer for modified ClientHello (original + SNI extension).
 * Max original ClientHello ~200 bytes + SNI overhead 11 + 255 = ~466.
 * 1024 provides ample headroom. */
#define SNI_SEND_BUF_SIZE       1024

/* Minimum ClientHello size: 5 record + 4 handshake + 2 version +
 * 32 random + 1 session_id_len + 2 cipher_len + 1 comp_len = 47 */
#define SNI_MIN_CLIENTHELLO_LEN 47

/* TLS record and handshake type constants */
#define TLS_CONTENT_HANDSHAKE   0x16
#define TLS_HS_CLIENT_HELLO     0x01

/* SNI extension type (server_name, RFC 6066) */
#define TLS_EXT_SERVER_NAME     0x0000

/* Server name type: host_name */
#define SNI_NAME_TYPE_HOSTNAME  0x00

/* ------------------------------------------------------------------ */
/*  NIDs for hooking                                                  */
/* ------------------------------------------------------------------ */

/* sceHttpCreateConnection in sceHttp library */
#define NID_sceHttpCreateConnection         0x8EEFD953

/* sceHttpCreateConnectionWithURL in sceHttp library */
#define NID_sceHttpCreateConnectionWithURL  0xCDF8ECB9

/* sceNetInetSend in sceNetInet library */
#define NID_sceNetInetSend                  0x7AA671BC

/* ------------------------------------------------------------------ */
/*  Anti-brick: validation constants                                  */
/* ------------------------------------------------------------------ */

/* Minimum text segment sizes (bytes) — if smaller, skip hooking */
#define SNI_SSL_MIN_TEXT_SIZE   0x4000   /* 16 KB for sceSSL_Library  */
#define SNI_HTTP_MIN_TEXT_SIZE  0x8000   /* 32 KB for sceHTTP_Library */

/* ------------------------------------------------------------------ */
/*  Public API                                                        */
/* ------------------------------------------------------------------ */

/**
 * Install SNI hooks in the SSL and HTTP modules.
 *
 * Called from syspatch.c when sceHTTP_Library loads and TLS upgrade
 * is enabled.  Hooks HTTP connection functions to capture hostnames
 * and hooks the socket send path to inject SNI into ClientHello.
 *
 * @param ssl_mod   Pointer to sceSSL_Library module descriptor
 * @param http_mod  Pointer to sceHTTP_Library module descriptor
 *
 * Returns:
 *    >0  number of hooks installed (up to 3)
 *     0  no hooks installed (safe fallback — original behaviour)
 *    <0  validation error (safe fallback)
 *
 * Anti-brick: On ANY failure, the PSP's original TLS handshake
 * proceeds without SNI.  Shared-hosting sites may still fail, but
 * dedicated-IP sites work normally.
 */
int patchSslSni(SceModule *ssl_mod, SceModule *http_mod);

/**
 * Clean up SNI module state.
 *
 * Safe to call even if hooks were never installed.
 * Note: code patches persist until reboot.
 */
void ssl_sni_cleanup(void);

/**
 * Query current SNI hook status.
 *
 * @return >0 = active (number of hooks installed),
 *          0 = inactive,
 *         <0 = error code
 */
int ssl_sni_get_status(void);

#endif /* __SSL_SNI_H__ */
