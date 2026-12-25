/*
 * dns_override.h - DNS override for fan-run game server replacements
 *
 * Part of ARK-5 Custom Firmware
 *
 * When Sony shut down the original PSP game servers, fan communities
 * built replacement servers.  Connecting to them requires DNS
 * redirection: the PSP must resolve the original game server hostname
 * (e.g. socomftb2.psp.online.scea.com) to the fan server's IP
 * (e.g. 67.222.156.250 for PS Rewired).
 *
 * Traditionally users had to change their PSP's DNS settings to point
 * at a custom DNS server.  This module eliminates that step by hooking
 * sceNetResolverStartNtoA at the firmware level, intercepting hostname
 * lookups and returning fan-server IPs directly.
 *
 * Override sources (checked in order):
 *   1. User config file: ms0:/PSP/SAVEDATA/ARK_01234/dns_overrides.txt
 *      Format: one "hostname=ip" pair per line, # comments
 *   2. Built-in defaults: hardcoded mappings for major fan servers
 *      (PS Rewired, AG Racing Foundation, MOHH Revival, etc.)
 *
 * This module hooks sceNetResolverStartNtoA, preferring an EXPORT
 * hook (via HIJACK_FUNCTION) on sceNetResolver_Service, which
 * intercepts all callers.  Triggered when sceNetApctl_Library loads,
 * which guarantees the resolver is already available.
 *
 * Anti-brick protections:
 *   - Module pointer validation (NULL, text_addr, text_size)
 *   - Import stub signature verification (MIPS J+NOP pattern)
 *   - Original function pointer saved and validated before each call
 *   - All failures fall through to original resolver (no crash)
 *   - Config file parse errors skip bad lines (not fatal)
 *   - IP address validation before storing overrides
 *   - Patches are session-only; original firmware reloads on boot
 */

#ifndef __DNS_OVERRIDE_H__
#define __DNS_OVERRIDE_H__

#include <psploadcore.h>
#include <pspsdk.h>

/* ------------------------------------------------------------------ */
/*  Constants                                                         */
/* ------------------------------------------------------------------ */

/* Maximum number of DNS override entries (built-in + user config).
 * Each entry is ~260 bytes, so 64 entries ≈ 16 KB. */
#define DNS_MAX_ENTRIES         64

/* Maximum hostname length for override entries */
#define DNS_MAX_HOSTNAME_LEN    255

/* Maximum line length in config file */
#define DNS_MAX_LINE_LEN        320

/* Maximum path length for config file */
#define DNS_PATH_MAX            256

/* Config file name on memory stick */
#define DNS_CONFIG_FILENAME     "dns_overrides.txt"

/* ------------------------------------------------------------------ */
/*  NIDs for hooking                                                  */
/* ------------------------------------------------------------------ */

/* sceNetResolverStartNtoA in sceNetResolver library
 * int sceNetResolverStartNtoA(int rid, const char *hostname,
 *     struct in_addr *addr, unsigned int timeout, int retry)
 */
#define NID_sceNetResolverStartNtoA     0x224C5F44

/* ------------------------------------------------------------------ */
/*  Anti-brick: validation constants                                  */
/* ------------------------------------------------------------------ */

/* Minimum text segment size for sceNet_Service module */
#define DNS_NET_MIN_TEXT_SIZE    0x4000  /* 16 KB */

/* ------------------------------------------------------------------ */
/*  Public API                                                        */
/* ------------------------------------------------------------------ */

/**
 * Install DNS override hooks in the network resolver.
 *
 * Called from syspatch.c when sceNetApctl_Library loads (which
 * guarantees sceNetResolver_Service is already loaded) and
 * the DNS override feature is enabled in settings.
 *
 * Loads override entries from:
 *   1. Built-in defaults (major fan server mappings)
 *   2. User config file (ms0:/PSP/SAVEDATA/ARK_01234/dns_overrides.txt)
 *
 * Then hooks sceNetResolverStartNtoA to intercept DNS lookups.
 *
 * @param net_mod   Pointer to sceNet_Service module descriptor (may be
 *                  NULL — Strategy 2 export hook will still be tried)
 *
 * Returns:
 *   >0   hook installed successfully (number of override entries loaded)
 *    0   no hook installed (safe fallback — original resolver used)
 *   <0   validation error (safe fallback)
 *
 * Anti-brick: On ANY failure, the PSP's original DNS resolution
 * proceeds normally.  Games simply won't connect to fan servers
 * (same as without this module).
 */
int patchDnsOverride(SceModule *net_mod);

/**
 * Clean up DNS override module state.
 *
 * Safe to call even if hooks were never installed.
 * Note: code patches persist until reboot.
 */
void dns_override_cleanup(void);

/**
 * Query current DNS override status.
 *
 * @return >0 = active (number of override entries loaded),
 *          0 = inactive,
 *         <0 = error code
 */
int dns_override_get_status(void);

#endif /* __DNS_OVERRIDE_H__ */
