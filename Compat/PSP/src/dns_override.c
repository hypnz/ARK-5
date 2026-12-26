/*
 * dns_override.c - DNS override for fan-run game server replacements
 *
 * Part of ARK-5 Custom Firmware
 *
 * See dns_override.h for architecture overview.
 *
 * Hook target:
 *   sceNetResolverStartNtoA (NID 0x224C5F44) in "sceNetResolver" library,
 *   imported by game modules.  We hook the export in sceNetResolver_Service
 *   (via HIJACK_FUNCTION) so ALL callers benefit.
 *
 * Override table:
 *   Static array of hostname→IP pairs, populated at init from:
 *     1. Built-in defaults (compiled-in fan server mappings)
 *     2. User config file on memory stick (overrides/extends defaults)
 *
 * On DNS lookup:
 *   - Scan override table for matching hostname (case-insensitive)
 *   - If found: write IP directly to addr, return 0 (success)
 *   - If not found: call original sceNetResolverStartNtoA
 */

#include <stdio.h>
#include <string.h>
#include <pspsdk.h>
#include <pspiofilemgr.h>
#include <pspnet.h>
#include <pspnet_resolver.h>
#include <psputilsforkernel.h>

#include <systemctrl.h>
#include <systemctrl_se.h>
#include <systemctrl_ark.h>
#include <cfwmacros.h>

#include "dns_override.h"

/* ------------------------------------------------------------------ */
/*  Override table                                                    */
/* ------------------------------------------------------------------ */

typedef struct {
    char hostname[DNS_MAX_HOSTNAME_LEN + 1];  /* null-terminated hostname */
    u32  ip_addr;                              /* network byte order      */
} DnsEntry;

static DnsEntry *g_dns_table = NULL;
static int      g_dns_count = 0;       /* entries currently loaded       */
static int      g_dns_status = 0;      /* 0=inactive, >0=hooks installed */
static int      g_dns_hooks = 0;       /* guard against double-hooking   */

/* Original sceNetResolverStartNtoA function pointer */
static int (*g_orig_ResolverStartNtoA)(int, const char *, void *, unsigned int, int) = NULL;

/* ------------------------------------------------------------------ */
/*  Case-insensitive string comparison (not available in PSP kernel)   */
/* ------------------------------------------------------------------ */

static int dns_stricmp(const char *a, const char *b)
{
    while (*a && *b) {
        unsigned char ca = (unsigned char)*a, cb = (unsigned char)*b;
        if (ca >= 'A' && ca <= 'Z') ca += 32;
        if (cb >= 'A' && cb <= 'Z') cb += 32;
        if (ca != cb) return ca - cb;
        a++; b++;
    }
    return (unsigned char)*a - (unsigned char)*b;
}

/* Import from systemctrl for ARK config (pointer in pspcompat) */
extern ARKConfig* ark_config;

/* ------------------------------------------------------------------ */
/*  Anti-brick: module validation                                     */
/* ------------------------------------------------------------------ */

/**
 * Validate a module pointer for safe patching.
 */
static int validate_module(SceModule *mod, u32 min_text)
{
    if (mod == NULL)
        return 0;
    if (mod->text_addr == 0 || mod->text_addr < 0x88000000)
        return 0;
    if (mod->text_size < min_text)
        return 0;
    return 1;
}

/**
 * Validate a function address extracted from an import stub.
 */
static int validate_func_addr(u32 addr)
{
    if (addr == 0)
        return 0;
    /* Must be in kernel space (consistent with IS_KERNEL_ADDR macro) */
    if (!IS_KERNEL_ADDR(addr))
        return 0;
    /* Must be word-aligned */
    if (addr & 3)
        return 0;
    return 1;
}

/* ------------------------------------------------------------------ */
/*  IP address parsing                                                */
/* ------------------------------------------------------------------ */

/**
 * Parse an IPv4 dotted-decimal string into network byte order u32.
 *
 * Returns 1 on success (result in *out), 0 on invalid format.
 * We implement this ourselves because the PSP kernel doesn't
 * expose inet_aton in all contexts.
 */
static int parse_ipv4(const char *str, u32 *out)
{
    u32 octets[4];
    int i;
    const char *p = str;

    for (i = 0; i < 4; i++) {
        u32 val = 0;
        int digits = 0;

        while (*p >= '0' && *p <= '9') {
            val = val * 10 + (*p - '0');
            digits++;
            p++;
            if (digits > 3 || val > 255)
                return 0;
        }
        if (digits == 0)
            return 0;

        octets[i] = val;

        if (i < 3) {
            if (*p != '.')
                return 0;
            p++;
        }
    }

    /* Must have consumed entire string (allow trailing whitespace) */
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
        p++;
    if (*p != '\0')
        return 0;

    /* Network byte order (big-endian): first octet in lowest byte */
    *out = (octets[0]) | (octets[1] << 8) | (octets[2] << 16) | (octets[3] << 24);
    return 1;
}

/* ------------------------------------------------------------------ */
/*  Override table management                                         */
/* ------------------------------------------------------------------ */

/**
 * Add an entry to the override table.
 *
 * If hostname already exists, the IP is updated (last write wins,
 * so user config overrides built-in defaults).
 *
 * Returns 1 if added/updated, 0 if table full or invalid input.
 */
static int dns_add_entry(const char *hostname, u32 ip_addr)
{
    int i;
    int len;

    if (hostname == NULL || g_dns_table == NULL)
        return 0;

    len = strlen(hostname);
    if (len == 0 || len > DNS_MAX_HOSTNAME_LEN)
        return 0;

    /* Check for existing entry (case-insensitive) — update IP */
    for (i = 0; i < g_dns_count; i++) {
        if (dns_stricmp(g_dns_table[i].hostname, hostname) == 0) {
            g_dns_table[i].ip_addr = ip_addr;
            return 1;
        }
    }

    /* Add new entry if table not full */
    if (g_dns_count >= DNS_MAX_ENTRIES)
        return 0;

    strncpy(g_dns_table[g_dns_count].hostname, hostname, DNS_MAX_HOSTNAME_LEN);
    g_dns_table[g_dns_count].hostname[DNS_MAX_HOSTNAME_LEN] = '\0';
    g_dns_table[g_dns_count].ip_addr = ip_addr;
    g_dns_count++;
    return 1;
}

/**
 * Look up a hostname in the override table.
 *
 * Returns the IP (network byte order) if found, 0 if not found.
 * Note: 0.0.0.0 is never a valid game server IP, so 0 is safe as
 * a "not found" sentinel.
 */
static u32 dns_lookup(const char *hostname)
{
    int i;

    if (hostname == NULL || g_dns_table == NULL)
        return 0;

    for (i = 0; i < g_dns_count; i++) {
        if (dns_stricmp(g_dns_table[i].hostname, hostname) == 0)
            return g_dns_table[i].ip_addr;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/*  Built-in default mappings                                         */
/* ------------------------------------------------------------------ */

/**
 * Register built-in fan server DNS overrides.
 *
 * These are the well-known hostname→IP mappings used by the major
 * PSP fan server communities.  Source: PPSSPP infra-dns.json and
 * community documentation.
 *
 * User config file entries override these (last write wins).
 */
static void dns_load_defaults(void)
{
    u32 ip;

    /* ---- PS Rewired (67.222.156.250) ---- */
    /* Multi-game server hub: PS2, PSP, PS3 emulated servers */

    if (parse_ipv4("67.222.156.250", &ip)) {
        /* SOCOM Fireteam Bravo */
        dns_add_entry("socompsp-prod.muis.pdonline.scea.com", ip);
        dns_add_entry("socomftb.online.scee.com", ip);

        /* SOCOM Fireteam Bravo Public Beta */
        dns_add_entry("socompsp-pubeta.muis.pdonline.scea.com", ip);

        /* SOCOM Fireteam Bravo 2 */
        dns_add_entry("socomftb2.online.scee.com", ip);
        dns_add_entry("socomftb2.psp.online.scea.com", ip);

        /* SOCOM Tactical Strike */
        dns_add_entry("socomtacticspsp.online.scee.com", ip);
        dns_add_entry("socomtactics.psp.online.scea.com", ip);

        /* Syphon Filter: Dark Mirror */
        dns_add_entry("syphonfilterdm-prod.pdonline.scea.com", ip);

        /* Ratchet & Clank: Size Matters (uses PS Rewired DNS too) */
        /* No specific hostname known — game uses DNAS/matchmaking */
    }

    /* ---- AG Racing Foundation (147.135.213.57) ---- */
    /* WipEout Pulse, WipEout 2048, WipEout HD, MotorStorm: Arctic Edge */

    if (parse_ipv4("147.135.213.57", &ip)) {
        /* WipEout Pure */
        dns_add_entry("hub.psnexus.net", ip);
        dns_add_entry("ingame.scea.com", ip);
        dns_add_entry("wipeoutpurepsp.scej-online.jp", ip);
    }

    /* ---- MOHH Revival Project (81.49.107.142) ---- */
    /* Medal of Honor: Heroes */

    /* Note: MoHH uses EA's server infrastructure.  The EA hostnames
     * are handled by the eahub.eu mapping below, but the MOHH Revival
     * project has its own dedicated DNS server at 81.49.107.142.
     * Games using EA's infrastructure should point to eahub.eu. */

    /* ---- Sega Rally Revo (146.190.205.197) ---- */

    if (parse_ipv4("146.190.205.197", &ip)) {
        dns_add_entry("sega-rally-psp.lsg.mmp3.demonware.net", ip);
        dns_add_entry("sega-rally-psp.auth.mmp3.demonware.net", ip);
    }

    /* ---- EA Hub / OpenSpy (eahub.eu → resolve separately) ---- */
    /* EA games use *.ea.com hostnames.  The fan community runs
     * eahub.eu as a replacement.  Since we can't do CNAME-style
     * resolution here (we need a fixed IP), users who want EA game
     * support should add the eahub.eu IP to their config file:
     *
     *   # EA games (get current IP: nslookup eahub.eu)
     *   pspmoh07.ea.com=<eahub.eu IP>
     *   pspmoh08.ea.com=<eahub.eu IP>
     *   ...
     *
     * We don't hardcode eahub.eu's IP because it may change. */

    /* ---- Portable Ops (mpo.savemgo.com) ---- */
    /* Like EA games, the target is a hostname (mpo.savemgo.com),
     * not a fixed IP.  Users should add the resolved IP:
     *
     *   mpoweb.konamionline.com=<mpo.savemgo.com IP>
     *   info.service.konamionline.com=<mpo.savemgo.com IP>
     */

    /* ---- OutRun 2006: Coast 2 Coast (45.7.228.197) ---- */
    /* OutRun 2006 uses GameSpy for matchmaking.  The specific
     * hostnames depend on the game's region, but the community
     * DNS at 45.7.228.197 handles all of them.  Add specific
     * hostnames via the config file:
     *   outrun2006.master.gamespy.com=45.7.228.197
     *   outrun2006.available.gamespy.com=45.7.228.197
     */
}

/* ------------------------------------------------------------------ */
/*  Config file loading                                               */
/* ------------------------------------------------------------------ */

/**
 * Load DNS overrides from user config file.
 *
 * File format: one entry per line, "hostname=ip_address"
 *   - Lines starting with # are comments
 *   - Empty lines are skipped
 *   - Invalid lines are silently skipped
 *   - Duplicate hostnames: last wins (overrides built-in defaults)
 *
 * @return Number of entries loaded from file, 0 if file not found/empty
 */
static int dns_load_config(void)
{
    char filepath[DNS_PATH_MAX];
    char line[DNS_MAX_LINE_LEN];
    int fd;
    int loaded = 0;
    int line_pos = 0;
    char ch;
    int bytes_read;

    /* Build config file path using ARK config directory */
    if (ark_config == NULL)
        return 0;

    int dir_len = strlen(ark_config->arkpath);
    if (dir_len == 0 || dir_len + 1 + sizeof(DNS_CONFIG_FILENAME) > DNS_PATH_MAX)
        return 0;

    memcpy(filepath, ark_config->arkpath, dir_len);
    /* Ensure trailing slash */
    if (filepath[dir_len - 1] != '/') {
        filepath[dir_len] = '/';
        dir_len++;
    }
    memcpy(filepath + dir_len, DNS_CONFIG_FILENAME, sizeof(DNS_CONFIG_FILENAME));

    /* Try to open config file */
    fd = sceIoOpen(filepath, PSP_O_RDONLY, 0);
    if (fd < 0)
        return 0;  /* File doesn't exist — not an error */

    /* Read and parse line by line */
    while (1) {
        bytes_read = sceIoRead(fd, &ch, 1);
        if (bytes_read <= 0 || ch == '\n' || ch == '\r') {
            /* End of line or end of file — process line */
            if (line_pos > 0) {
                line[line_pos] = '\0';

                /* Skip comments and empty lines */
                if (line[0] != '#' && line[0] != '\0') {
                    /* Find the '=' separator */
                    char *eq = strchr(line, '=');
                    if (eq != NULL && eq != line) {
                        *eq = '\0';
                        char *hostname = line;
                        char *ip_str = eq + 1;

                        /* Trim leading/trailing spaces from hostname */
                        while (*hostname == ' ' || *hostname == '\t')
                            hostname++;
                        char *end = eq - 1;
                        while (end > hostname && (*end == ' ' || *end == '\t'))
                            *end-- = '\0';

                        /* Trim leading spaces from IP */
                        while (*ip_str == ' ' || *ip_str == '\t')
                            ip_str++;

                        /* Parse and add */
                        u32 ip_val;
                        if (strlen(hostname) > 0 && parse_ipv4(ip_str, &ip_val)) {
                            if (dns_add_entry(hostname, ip_val))
                                loaded++;
                        }
                    }
                }
                line_pos = 0;
            }

            if (bytes_read <= 0)
                break;  /* EOF */
            continue;    /* Skip \r or process next line */
        }

        /* Accumulate character (drop if line too long) */
        if (line_pos < DNS_MAX_LINE_LEN - 1) {
            line[line_pos++] = ch;
        }
    }

    sceIoClose(fd);
    return loaded;
}

/* ------------------------------------------------------------------ */
/*  Hooked sceNetResolverStartNtoA                                    */
/* ------------------------------------------------------------------ */

/**
 * Our hook for sceNetResolverStartNtoA.
 *
 * Checks hostname against the override table.  If found, writes
 * the fan-server IP directly into the addr struct and returns
 * success (0).  If not found, calls the original resolver.
 *
 * @param rid       Resolver ID
 * @param hostname  Hostname to resolve
 * @param addr      Output: struct in_addr to receive the IP
 * @param timeout   Timeout in microseconds
 * @param retry     Number of retries
 * @return 0 on success, <0 on error
 */
static int hook_ResolverStartNtoA(int rid, const char *hostname,
                                  void *addr, unsigned int timeout,
                                  int retry)
{
    /* Safety: original function must be valid */
    if (g_orig_ResolverStartNtoA == NULL)
        return -1;

    /* Check override table */
    if (hostname != NULL && addr != NULL) {
        u32 override_ip = dns_lookup(hostname);
        if (override_ip != 0) {
            /* Found in override table — write IP directly.
             * struct in_addr is just a u32 in network byte order. */
            *((u32 *)addr) = override_ip;
            return 0;  /* Success */
        }
    }

    /* Not in override table — use original resolver */
    return g_orig_ResolverStartNtoA(rid, hostname, addr, timeout, retry);
}

/* ------------------------------------------------------------------ */
/*  Hook installation                                                 */
/* ------------------------------------------------------------------ */

/**
 * Install DNS override hooks.
 *
 * Two strategies, tried in order:
 *   1. Import hooking: redirect the sceNetResolverStartNtoA import
 *      stub in sceNet_Service (if available).
 *   2. Export hooking: HIJACK_FUNCTION on the resolver module's
 *      export.  This is the preferred path — it hooks all callers
 *      regardless of which module imports the resolver.
 *
 * Called when sceNetApctl_Library loads, which guarantees the
 * resolver module is already loaded.
 */
static int install_resolver_hook(SceModule *net_mod)
{
    u32 import_addr;
    u32 instr;
    u32 j_target;

    /* Strategy 1: Hook the import of sceNetResolverStartNtoA in net_mod.
     * Skip if net_mod is NULL (sceNet_Service not found). */
    if (net_mod == NULL)
        goto strategy2;

    import_addr = sctrlFindImportByNID(
        net_mod,
        "sceNetResolver",           /* library name */
        NID_sceNetResolverStartNtoA /* NID */
    );

    if (import_addr != 0) {
        /* Verify this is a MIPS J instruction (opcode bits [31:26] = 0x02) */
        instr = _lw(import_addr);
        if ((instr >> 26) != 0x02) {
            /* Not a jump — unexpected stub format */
            return 0;
        }

        /* Extract the J target address:
         * J target = (instr[25:0] << 2) | (import_addr & 0xF0000000) */
        j_target = ((instr & 0x03FFFFFF) << 2) | (import_addr & 0xF0000000);

        /* Validate the target address */
        if (!validate_func_addr(j_target))
            return 0;

        /* Save original function pointer (only if not already saved) */
        if (g_orig_ResolverStartNtoA == NULL) {
            g_orig_ResolverStartNtoA = (void *)j_target;
        }

        /* Redirect import to our hook */
        REDIRECT_FUNCTION(import_addr, hook_ResolverStartNtoA);
        return 1;
    }

    /* Strategy 2: Hook the resolver export directly.
     * Find sceNetResolverStartNtoA in the sceNetResolver_Service module. */
strategy2:
    {
        u32 func_addr = sctrlHENFindFunction(
            "sceNetResolver_Service",  /* module name */
            "sceNetResolver",          /* library name */
            NID_sceNetResolverStartNtoA
        );

        if (func_addr != 0 && validate_func_addr(func_addr)) {
            /* Use HIJACK_FUNCTION for export hooking.
             * The macro creates a trampoline and assigns it to the
             * function pointer so we can call the original. */
            HIJACK_FUNCTION(func_addr, hook_ResolverStartNtoA, g_orig_ResolverStartNtoA);
            return 1;
        }
    }

    return 0;
}

/* ------------------------------------------------------------------ */
/*  Public API                                                        */
/* ------------------------------------------------------------------ */

int patchDnsOverride(SceModule *net_mod)
{
    /* Re-entry guard: prevent double-hooking on module reload */
    if (g_dns_hooks > 0)
        return g_dns_status;

    /* Validate module (if available — net_mod may be NULL when
     * sceNet_Service is not found, in which case Strategy 2
     * will try the export hook directly) */
    if (net_mod != NULL && !validate_module(net_mod, DNS_NET_MIN_TEXT_SIZE))
        return -1;

    /* Allocate DNS override table on demand (saves ~16.6 KB of P1 BSS when DNS is off) */
    if (g_dns_table == NULL) {
        g_dns_table = (DnsEntry *)oe_malloc(sizeof(DnsEntry) * DNS_MAX_ENTRIES);
        if (g_dns_table == NULL)
            return -2;
        memset(g_dns_table, 0, sizeof(DnsEntry) * DNS_MAX_ENTRIES);
    }

    /* Step 1: Load built-in default mappings */
    dns_load_defaults();

    /* Step 2: Load user config file (overrides/extends defaults) */
    dns_load_config();

    /* If no entries were loaded, nothing to hook */
    if (g_dns_count == 0)
        return 0;

    /* Step 3: Install the resolver hook */
    if (install_resolver_hook(net_mod)) {
        g_dns_hooks = 1;
        g_dns_status = g_dns_count;
        return g_dns_status;
    }

    /* Hook installation failed.  Both strategies were tried:
     * Strategy 1 (import hook) and Strategy 2 (export hook via
     * HIJACK_FUNCTION).  The original resolver remains active. */
    g_dns_status = 0;
    return 0;
}

void dns_override_cleanup(void)
{
    /* Note: code patches (REDIRECT_FUNCTION / HIJACK_FUNCTION) persist
     * until reboot.  The hook is still active in code memory, so we must
     * NOT null g_orig_ResolverStartNtoA — the hook needs it to fall
     * through to the original resolver.  Clearing the lookup table is
     * enough: the hook will find no overrides and pass everything through. */
    g_dns_count = 0;
    g_dns_status = 0;
    /* g_dns_hooks and g_orig_ResolverStartNtoA intentionally preserved —
     * hooks are still patched in code memory and must remain callable. */
}

int dns_override_get_status(void)
{
    return g_dns_status;
}
