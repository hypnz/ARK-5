/*
 * Per-game settings profiles for ARK-5
 *
 * Loads game-specific configuration overrides from
 * GAMEPROFILES/<GAMEID>.TXT at game launch time.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#include <string.h>
#include <strings.h>
#include <stdio.h>
#include <stdlib.h>
#include <pspkernel.h>
#include <pspiofilemgr.h>

#include <systemctrl.h>
#include <systemctrl_se.h>
#include <systemctrl_ark.h>

#include "main.h"
#include "gameprofile.h"

#define PROFILE_DIR "GAMEPROFILES/"
#define PROFILE_EXT ".TXT"
#define PROFILE_LINE_MAX 256
#define PROFILE_BUF_MAX  4096

/* ------------------------------------------------------------------ */
/* Trim leading/trailing whitespace in-place, return trimmed pointer   */
/* ------------------------------------------------------------------ */
static char* trimWhitespace(char* s){
    while (*s == ' ' || *s == '\t') s++;
    if (*s == '\0') return s;
    char* end = s + strlen(s) - 1;
    while (end > s && (*end == ' ' || *end == '\t' || *end == '\r' || *end == '\n'))
        *end-- = '\0';
    return s;
}

/* ------------------------------------------------------------------ */
/* Apply a single setting key + enabled flag to se_config               */
/* Mirrors the logic in SystemControl/src/settings.c settingsHandler   */
/* Only the game-relevant settings are handled here.                   */
/* ------------------------------------------------------------------ */
static void applyProfileSetting(const char* key, int enabled){

    /* CPU clock settings */
    if (strcasecmp(key, "cpuclock:333") == 0 || strcasecmp(key, "overclock") == 0){
        if (enabled)
            se_config->cpubus_clock = CPU_BUS_CLOCK_333;
        else if (se_config->cpubus_clock == CPU_BUS_CLOCK_333)
            se_config->cpubus_clock = 0;
    }
    else if (strcasecmp(key, "cpuclock:133") == 0 || strcasecmp(key, "powersave") == 0){
        if (enabled)
            se_config->cpubus_clock = CPU_BUS_CLOCK_133;
        else if (se_config->cpubus_clock == CPU_BUS_CLOCK_133)
            se_config->cpubus_clock = 0;
    }
    else if (strcasecmp(key, "cpuclock:222") == 0 || strcasecmp(key, "defaultclock") == 0){
        if (enabled)
            se_config->cpubus_clock = CPU_BUS_CLOCK_222;
        else if (se_config->cpubus_clock == CPU_BUS_CLOCK_222)
            se_config->cpubus_clock = 0;
    }
    else if (strcasecmp(key, "cpuclock:383") == 0){
        if (enabled) se_config->cpubus_clock = CPU_BUS_CLOCK_383;
    }
    else if (strcasecmp(key, "cpuclock:403") == 0){
        if (enabled) se_config->cpubus_clock = CPU_BUS_CLOCK_403;
    }
    else if (strcasecmp(key, "cpuclock:423") == 0){
        if (enabled) se_config->cpubus_clock = CPU_BUS_CLOCK_423;
    }
    else if (strcasecmp(key, "cpuclock:443") == 0){
        if (enabled) se_config->cpubus_clock = CPU_BUS_CLOCK_443;
    }
    else if (strncasecmp(key, "cpuclock:", 9) == 0){
        /* custom cpu clock value */
        if (enabled){
            unsigned long r = strtoul(key + 9, NULL, 10);
            if (r > 0 && r <= 500){
                se_config->custom_cpu_clock = r;
                se_config->cpubus_clock = CPU_BUS_CLOCK_CUSTOM;
            }
        }
        else se_config->custom_cpu_clock = 0;
    }
    else if (strncasecmp(key, "busclock:", 9) == 0){
        if (enabled){
            unsigned long r = strtoul(key + 9, NULL, 10);
            if (r > 0 && r <= 250)
                se_config->custom_bus_clock = r;
        }
        else se_config->custom_bus_clock = 0;
    }
    /* Overclock table */
    else if (strncasecmp(key, "overclockvalues:", 16) == 0){
        if (enabled){
            const char* val = key + 16;
            if (strcasecmp(val, "auto") == 0)        se_config->overclock_table = 0;
            else if (strcasecmp(val, "table1") == 0) se_config->overclock_table = 1;
            else if (strcasecmp(val, "table2") == 0) se_config->overclock_table = 2;
        }
        else se_config->overclock_table = 0;
    }
    else if (strcasecmp(key, "overclock_cleanup") == 0){
        se_config->overclock_cleanup = enabled;
    }
    /* Clock manager */
    else if (strcasecmp(key, "clockmgr") == 0){
        se_config->clockmgr_enabled = enabled;
    }
    else if (strncasecmp(key, "clockprofile_game:", 18) == 0){
        if (enabled){
            const char* val = key + 18;
            if (strcasecmp(val, "default") == 0)     se_config->clock_profile_game = CPU_BUS_CLOCK_DEFAULT;
            else if (strcmp(val, "133") == 0)         se_config->clock_profile_game = CPU_BUS_CLOCK_133;
            else if (strcmp(val, "222") == 0)         se_config->clock_profile_game = CPU_BUS_CLOCK_222;
            else if (strcmp(val, "333") == 0)         se_config->clock_profile_game = CPU_BUS_CLOCK_333;
            else if (strcmp(val, "383") == 0)         se_config->clock_profile_game = CPU_BUS_CLOCK_383;
            else if (strcmp(val, "403") == 0)         se_config->clock_profile_game = CPU_BUS_CLOCK_403;
            else if (strcmp(val, "423") == 0)         se_config->clock_profile_game = CPU_BUS_CLOCK_423;
            else if (strcmp(val, "443") == 0)         se_config->clock_profile_game = CPU_BUS_CLOCK_443;
            else if (strcasecmp(val, "custom") == 0) se_config->clock_profile_game = CPU_BUS_CLOCK_CUSTOM;
        }
        else se_config->clock_profile_game = CPU_BUS_CLOCK_DEFAULT;
    }
    else if (strcasecmp(key, "battery_step_down") == 0){
        se_config->battery_step_down = enabled;
    }
    /* Memory and cache settings */
    else if (strncasecmp(key, "highmem", 7) == 0){
        const char* c = strchr(key, ':');
        se_config->high_memory_use = enabled;
        if (enabled && c){
            if (strcasecmp(c+1, "auto") == 0)      se_config->high_memory_use = HIGHMEM_AUTO_USE;
            else if (strcasecmp(c+1, "force16") == 0) se_config->high_memory_use = HIGHMEM_FORCE_16;
            else if (strcasecmp(c+1, "forcemax") == 0) se_config->high_memory_use = HIGHMEM_FORCE_MAX;
        }
    }
    else if (strcasecmp(key, "mscache") == 0 || strcasecmp(key, "mscache:4k") == 0){
        se_config->msspeed = enabled ? 1 : 0;
    }
    else if (strcasecmp(key, "mscache:8k") == 0){
        se_config->msspeed = enabled ? 2 : 0;
    }
    else if (strcasecmp(key, "mscache:16k") == 0){
        se_config->msspeed = enabled ? 3 : 0;
    }
    else if (strncasecmp(key, "infernocache", 12) == 0){
        const char* c = strchr(key, ':');
        se_config->iso_cache_type = enabled;
        if (enabled && c){
            if (strcasecmp(c+1, "lru") == 0) se_config->iso_cache_type = 1;
            else if (strcasecmp(c+1, "rr") == 0)  se_config->iso_cache_type = 2;
        }
    }
    /* UMD settings */
    else if (strncasecmp(key, "umdseek_", 8) == 0){
        unsigned long r = strtoul(key + 8, NULL, 10);
        se_config->umdseek = enabled ? r : 0;
    }
    else if (strncasecmp(key, "umdspeed_", 9) == 0){
        unsigned long r = strtoul(key + 9, NULL, 10);
        se_config->umdspeed = enabled ? r : 0;
    }
    /* Misc game-relevant settings */
    else if (strcasecmp(key, "noanalog") == 0){
        se_config->noanalog = enabled;
    }
    else if (strcasecmp(key, "noled") == 0){
        se_config->noled = enabled;
    }
    else if (strncasecmp(key, "skiplogos", 9) == 0){
        const char* c = strchr(key, ':');
        se_config->skiplogos = enabled;
        if (enabled && c){
            if (strcasecmp(c+1, "gameboot") == 0) se_config->skiplogos = 2;
            else if (strcasecmp(c+1, "coldboot") == 0) se_config->skiplogos = 3;
        }
    }
    else if (strncasecmp(key, "hidepics", 8) == 0){
        const char* c = strchr(key, ':');
        se_config->hidepics = enabled;
        if (enabled && c){
            if (strcasecmp(c+1, "pic0") == 0)   se_config->hidepics = 2;
            else if (strcasecmp(c+1, "pic1") == 0) se_config->hidepics = 3;
        }
    }
    else if (strcasecmp(key, "disablepause") == 0){
        se_config->disable_pause = enabled;
    }
    else if (strcasecmp(key, "vitamute") == 0){
        se_config->vitamute = enabled;
    }
    else if (strcasecmp(key, "hidedlc") == 0){
        se_config->hidedlc = enabled;
    }
    /* Networking — not typically per-game but supported for completeness */
    else if (strcasecmp(key, "dns") == 0){
        se_config->dns = enabled;
    }
}

/* ------------------------------------------------------------------ */
/* Parse one line of the profile file.                                  */
/* Format: [runlevel, ] setting_key, on|off                            */
/* Supports both 2-field (key, value) and 3-field (runlevel, key, val) */
/* ------------------------------------------------------------------ */
static void parseProfileLine(char* line){
    /* Skip comments and empty lines */
    if (line[0] == '#' || line[0] == ';' || line[0] == '\0')
        return;
    if (strncmp(line, "//", 2) == 0)
        return;

    /* Tokenize by comma */
    char* fields[3] = {NULL, NULL, NULL};
    int nfields = 0;
    char* p = line;

    fields[0] = p;
    nfields = 1;
    while (*p && nfields < 3){
        if (*p == ','){
            *p = '\0';
            fields[nfields] = p + 1;
            nfields++;
        }
        p++;
    }

    const char* key;
    const char* val;

    if (nfields == 3){
        /* 3-field format: runlevel, key, value — ignore runlevel */
        key = trimWhitespace(fields[1]);
        val = trimWhitespace(fields[2]);
    }
    else if (nfields == 2){
        /* 2-field format: key, value */
        key = trimWhitespace(fields[0]);
        val = trimWhitespace(fields[1]);
    }
    else {
        return; /* Not enough fields */
    }

    if (key[0] == '\0' || val[0] == '\0')
        return;

    /* Parse boolean value */
    int enabled = 0;
    if (strcasecmp(val, "on") == 0 || strcasecmp(val, "true") == 0 ||
        strcasecmp(val, "enabled") == 0 || strcmp(val, "1") == 0)
        enabled = 1;

    applyProfileSetting(key, enabled);
}

/* ------------------------------------------------------------------ */
/* loadGameProfile — main entry point                                   */
/* ------------------------------------------------------------------ */
int loadGameProfile(const char* gameid){
    if (gameid == NULL || gameid[0] == '\0')
        return -1;

    /* Validate game ID length (should be 9 chars like "ULUS10391") */
    int idlen = strlen(gameid);
    if (idlen < 4 || idlen > 12)
        return -2;

    /* Build profile path: <arkpath>/GAMEPROFILES/<GAMEID>.TXT */
    ARKConfig conf;
    sctrlArkGetConfig(&conf);

    char path[ARK_PATH_SIZE];
    int n = snprintf(path, sizeof(path), "%s%s%s%s",
                     conf.arkpath, PROFILE_DIR, gameid, PROFILE_EXT);
    if (n < 0 || (unsigned)n >= sizeof(path))
        return -3;

    /* Open the profile file */
    SceUID fd = sceIoOpen(path, PSP_O_RDONLY, 0777);
    if (fd < 0)
        return -4; /* No profile for this game — that's normal */

    /* Get file size */
    SceOff fsize = sceIoLseek(fd, 0, PSP_SEEK_END);
    if (fsize <= 0 || fsize > PROFILE_BUF_MAX){
        sceIoClose(fd);
        return -5;
    }
    sceIoLseek(fd, 0, PSP_SEEK_SET);

    /* Allocate buffer on heap to avoid kernel stack overflow */
    char* buf = malloc(PROFILE_BUF_MAX + 1);
    if (buf == NULL){
        sceIoClose(fd);
        return -6;
    }
    int bytesRead = sceIoRead(fd, buf, (int)fsize);
    sceIoClose(fd);

    if (bytesRead <= 0){
        free(buf);
        return -7;
    }
    buf[bytesRead] = '\0';

    /* Process line by line */
    char linebuf[PROFILE_LINE_MAX];
    char* src = buf;
    while (*src){
        /* Read one line */
        int i = 0;
        while (*src && *src != '\n' && *src != '\r' && i < PROFILE_LINE_MAX - 1){
            linebuf[i++] = *src++;
        }
        linebuf[i] = '\0';

        /* If line was truncated, skip remainder to next newline */
        while (*src && *src != '\n' && *src != '\r') src++;

        /* Skip newline characters */
        while (*src == '\n' || *src == '\r') src++;

        /* Parse the line */
        char* trimmed = trimWhitespace(linebuf);
        if (trimmed[0] != '\0')
            parseProfileLine(trimmed);
    }

    free(buf);

    /* Apply any CPU/bus clock override from the per-game profile immediately,
     * since SystemControl already ran its initial clock setup at boot. */
    switch (se_config->cpubus_clock){
        case CPU_BUS_CLOCK_133: sctrlHENSetSpeed(133, 66); break;
        case CPU_BUS_CLOCK_222: sctrlHENSetSpeed(222, 111); break;
        case CPU_BUS_CLOCK_333: sctrlHENSetSpeed(333, 166); break;
        case CPU_BUS_CLOCK_383: sctrlHENSetSpeed(383, 191); break;
        case CPU_BUS_CLOCK_403: sctrlHENSetSpeed(403, 201); break;
        case CPU_BUS_CLOCK_423: sctrlHENSetSpeed(423, 211); break;
        case CPU_BUS_CLOCK_443: sctrlHENSetSpeed(443, 221); break;
        case CPU_BUS_CLOCK_CUSTOM:
            if (se_config->custom_cpu_clock > 0 && se_config->custom_bus_clock > 0)
                sctrlHENSetSpeed(se_config->custom_cpu_clock, se_config->custom_bus_clock);
            break;
    }

    return 0;
}
