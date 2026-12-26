/*
 * ark_ssl.h - BearSSL TLS 1.2 Client Module for ARK-5
 *
 * User-mode PRX (ark_ssl.prx) providing real TLS 1.2 with:
 *   - ECDHE-RSA / ECDHE-ECDSA + AES-128/256-GCM + ChaCha20-Poly1305 + SHA-256/384
 *   - Server Name Indication (SNI, RFC 6066)
 *   - Full X.509 certificate verification (including SHA-256 & 4096-bit RSA)
 *     using DER root CA certificates from <arkpath>/certs/
 */

#ifndef __ARK_SSL_H__
#define __ARK_SSL_H__

#include <psptypes.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Connection flags for arkSslConnect */
#define ARK_SSL_FLAG_NONE        0x00
#define ARK_SSL_FLAG_NO_VERIFY   0x01  /* Skip cert chain/expiry verification (e.g. if RTC unset) */

/**
 * Initialize the ArkSSL subsystem and load root CA trust anchors
 * from <arkpath>/certs/ (or ms0:/PSP/SAVEDATA/ARK_01234/certs/).
 *
 * @param cert_dir  Optional directory containing DER .cer root CAs (NULL = default)
 * @return Number of trust anchors loaded (>= 0), or <0 on error
 */
int arkSslInit(const char *cert_dir);

/**
 * Shut down ArkSSL and free all loaded trust anchors and active sessions.
 */
void arkSslEnd(void);

/**
 * Perform a TLS 1.2 client handshake over an already-connected TCP socket
 * (sceNetInetConnect).
 *
 * @param sock      Connected sceNetInet socket descriptor
 * @param hostname  Target server hostname (used for SNI and certificate matching)
 * @param flags     Bitmask of ARK_SSL_FLAG_*
 * @return Session handle (>= 0) on success, or negative error code
 */
int arkSslConnect(int sock, const char *hostname, int flags);

/**
 * Read decrypted application data from a TLS 1.2 session.
 *
 * @param handle  Session handle from arkSslConnect()
 * @param buf     Destination buffer
 * @param len     Maximum bytes to read
 * @return Bytes read (> 0), 0 on clean EOF, or < 0 on error
 */
int arkSslRead(int handle, void *buf, int len);

/**
 * Encrypt and write application data to a TLS 1.2 session.
 *
 * @param handle  Session handle from arkSslConnect()
 * @param buf     Source buffer
 * @param len     Number of bytes to send
 * @return Bytes written (>= 0), or < 0 on error
 */
int arkSslWrite(int handle, const void *buf, int len);

/**
 * Gracefully close a TLS 1.2 session (sends close_notify) and free its buffer.
 * Does NOT close the underlying TCP socket.
 *
 * @param handle  Session handle from arkSslConnect()
 * @return 0 on success, < 0 on error
 */
int arkSslClose(int handle);

/**
 * Return the last BearSSL engine error code for a session handle (0 = no error).
 */
int arkSslGetLastError(int handle);

/**
 * Install transparent sceHttp -> BearSSL TLS 1.2 HTTPS hooks into sceHTTP_Library.
 * Called automatically on module_start().
 *
 * @return Number of sceHttp/sceHttps exports hooked (>= 0)
 */
int arkSslHookHttp(void);

#ifdef __cplusplus
}
#endif

#endif /* __ARK_SSL_H__ */
