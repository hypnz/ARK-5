/*
 * Per-game settings profile management for XMBControl
 *
 * Provides save/delete of per-game setting profiles from the XMB menu.
 * Profiles are stored as GAMEPROFILES/<GAMEID>.TXT in the ARK folder.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <pspiofilemgr.h>
#include <pspkernel.h>
#include <pspctrl.h>

#include <systemctrl.h>
#include <systemctrl_se.h>
#include <systemctrl_ark.h>
#include <rebootexconfig.h>

#include "main.h"

#define PROFILE_DIR       "GAMEPROFILES/"
#define PROFILE_EXT       ".TXT"
#define LINE_BUFFER_SIZE  256

/* Import external config structs */
extern CFWConfig config;
extern ARKConfig ark_config;
extern RebootexConfigARK rebootex_config;

/* Forward declarations from settings.c */
extern const char* clockProfileToStr(u8 profile);

/* ------------------------------------------------------------------ */
/* Get the current game ID, if available                               */
/* Returns pointer to 9-char game ID or NULL if not in game context    */
/* ------------------------------------------------------------------ */
const char* getCurrentGameId(void){
    if (rebootex_config.game_id[0] != '\0')
        return rebootex_config.game_id;
    if (rebootex_config.last_played.game_id[0] != '\0')
        return rebootex_config.last_played.game_id;
    return NULL;
}

/* ------------------------------------------------------------------ */
/* Check if a per-game profile exists for the given game ID            */
/* ------------------------------------------------------------------ */
int hasGameProfile(const char* gameid){
    if (gameid == NULL || gameid[0] == '\0')
        return 0;

    char path[ARK_PATH_SIZE];
    int n = snprintf(path, sizeof(path), "%s%s%s%s",
             ark_config.arkpath, PROFILE_DIR, gameid, PROFILE_EXT);
    if (n < 0 || (unsigned)n >= sizeof(path))
        return 0; /* Path too long */

    SceIoStat stat;
    return (sceIoGetstat(path, &stat) >= 0);
}

/* ------------------------------------------------------------------ */
/* Helper: write a single setting line                                  */
/* ------------------------------------------------------------------ */
static void writeProfileSetting(int fd, char* line, const char* key, int value){
    if (value)
        snprintf(line, LINE_BUFFER_SIZE, "always, %s, on\n", key);
    else
        snprintf(line, LINE_BUFFER_SIZE, "always, %s, off\n", key);
    sceIoWrite(fd, line, strlen(line));
}

static void writeClockProfileSetting(int fd, char* line, const char* prefix, u8 profile){
    if (profile != CPU_BUS_CLOCK_DEFAULT){
        snprintf(line, LINE_BUFFER_SIZE, "always, %s:%s, on\n",
                 prefix, clockProfileToStr(profile));
        sceIoWrite(fd, line, strlen(line));
    }
}

/* ------------------------------------------------------------------ */
/* Save current game-relevant settings as a per-game profile           */
/* Returns 0 on success, <0 on failure                                 */
/* ------------------------------------------------------------------ */
int saveGameProfile(const char* gameid){
    if (gameid == NULL || gameid[0] == '\0')
        return -1;

    /* Ensure GAMEPROFILES directory exists */
    char dirpath[ARK_PATH_SIZE];
    int nd = snprintf(dirpath, sizeof(dirpath), "%s%s", ark_config.arkpath, PROFILE_DIR);
    if (nd < 0 || (unsigned)nd >= sizeof(dirpath))
        return -4; /* Path too long */
    sceIoMkdir(dirpath, 0777); /* Ignore error if already exists */

    /* Build profile path */
    char path[ARK_PATH_SIZE];
    int np = snprintf(path, sizeof(path), "%s%s%s%s",
             ark_config.arkpath, PROFILE_DIR, gameid, PROFILE_EXT);
    if (np < 0 || (unsigned)np >= sizeof(path))
        return -5; /* Path too long */

    int fd = sceIoOpen(path, PSP_O_WRONLY | PSP_O_CREAT | PSP_O_TRUNC, 0777);
    if (fd < 0)
        return -2;

    char* line = malloc(LINE_BUFFER_SIZE);
    if (line == NULL){
        sceIoClose(fd);
        return -3;
    }

    /* Write header comment */
    snprintf(line, LINE_BUFFER_SIZE, "# ARK-5 Per-Game Profile: %s\n", gameid);
    sceIoWrite(fd, line, strlen(line));

    /* ---- CPU / Clock settings ---- */
    switch (config.clock_game){
        case CPU_BUS_CLOCK_133: writeProfileSetting(fd, line, "cpuclock:133", 1); break;
        case CPU_BUS_CLOCK_222: writeProfileSetting(fd, line, "cpuclock:222", 1); break;
        case CPU_BUS_CLOCK_333: writeProfileSetting(fd, line, "cpuclock:333", 1); break;
        case CPU_BUS_CLOCK_383: writeProfileSetting(fd, line, "cpuclock:383", 1); break;
        case CPU_BUS_CLOCK_403: writeProfileSetting(fd, line, "cpuclock:403", 1); break;
        case CPU_BUS_CLOCK_423: writeProfileSetting(fd, line, "cpuclock:423", 1); break;
        case CPU_BUS_CLOCK_443: writeProfileSetting(fd, line, "cpuclock:443", 1); break;
        case CPU_BUS_CLOCK_CUSTOM:
            /* Write custom CPU and bus clock values */
            if (se_config.custom_cpu_clock > 0){
                snprintf(line, LINE_BUFFER_SIZE, "always, cpuclock:%d, on\n",
                         (int)se_config.custom_cpu_clock);
                sceIoWrite(fd, line, strlen(line));
            }
            if (se_config.custom_bus_clock > 0){
                snprintf(line, LINE_BUFFER_SIZE, "always, busclock:%d, on\n",
                         (int)se_config.custom_bus_clock);
                sceIoWrite(fd, line, strlen(line));
            }
            break;
        default: break; /* Don't write if default */
    }
    switch (config.overclock_table){
        case 0: writeProfileSetting(fd, line, "overclockvalues:auto", 1); break;
        case 1: writeProfileSetting(fd, line, "overclockvalues:table1", 1); break;
        case 2: writeProfileSetting(fd, line, "overclockvalues:table2", 1); break;
    }
    writeProfileSetting(fd, line, "overclock_cleanup", config.overclock_cleanup);

    /* ---- Clock manager ---- */
    writeProfileSetting(fd, line, "clockmgr", config.clockmgr);
    writeClockProfileSetting(fd, line, "clockprofile_game", config.clockprofile_game);
    writeProfileSetting(fd, line, "battery_step_down", config.battery_step_down);

    /* ---- Memory and cache ---- */
    switch (config.highmem){
        case HIGHMEM_FORCE_OFF:   writeProfileSetting(fd, line, "highmem", 0); break;
        case HIGHMEM_DEFAULT_USE: writeProfileSetting(fd, line, "highmem", 1); break;
        case HIGHMEM_AUTO_USE:    writeProfileSetting(fd, line, "highmem:auto", 1); break;
        case HIGHMEM_FORCE_16:   writeProfileSetting(fd, line, "highmem:force16", 1); break;
        case HIGHMEM_FORCE_MAX:   writeProfileSetting(fd, line, "highmem:forcemax", 1); break;
    }
    switch (config.mscache){
        case 0: writeProfileSetting(fd, line, "mscache", 0); break;
        case 1: writeProfileSetting(fd, line, "mscache:4k", 1); break;
        case 2: writeProfileSetting(fd, line, "mscache:8k", 1); break;
        case 3: writeProfileSetting(fd, line, "mscache:16k", 1); break;
    }
    switch (config.infernocache){
        case 0: writeProfileSetting(fd, line, "infernocache", 0); break;
        case 1: writeProfileSetting(fd, line, "infernocache:lru", 1); break;
        case 2: writeProfileSetting(fd, line, "infernocache:rr", 1); break;
    }

    /* ---- Misc game-relevant settings ---- */
    writeProfileSetting(fd, line, "noanalog", config.noanalog);
    writeProfileSetting(fd, line, "noled", config.noled);
    switch (config.skiplogos){
        case 0: writeProfileSetting(fd, line, "skiplogos", 0); break;
        case 1: writeProfileSetting(fd, line, "skiplogos", 1); break;
        case 2: writeProfileSetting(fd, line, "skiplogos:gameboot", 1); break;
        case 3: writeProfileSetting(fd, line, "skiplogos:coldboot", 1); break;
    }
    switch (config.hidepics){
        case 0: writeProfileSetting(fd, line, "hidepics", 0); break;
        case 1: writeProfileSetting(fd, line, "hidepics", 1); break;
        case 2: writeProfileSetting(fd, line, "hidepics:pic0", 1); break;
        case 3: writeProfileSetting(fd, line, "hidepics:pic1", 1); break;
    }
    writeProfileSetting(fd, line, "disablepause", config.disablepause);
    writeProfileSetting(fd, line, "hidedlc", config.hidedlc);
    writeProfileSetting(fd, line, "vitamute", config.vitamute);
    writeProfileSetting(fd, line, "dns", config.dns);

    free(line);
    sceIoClose(fd);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Delete the per-game profile for the given game ID                    */
/* Returns 0 on success, <0 on failure                                 */
/* ------------------------------------------------------------------ */
int deleteGameProfile(const char* gameid){
    if (gameid == NULL || gameid[0] == '\0')
        return -1;

    char path[ARK_PATH_SIZE];
    int n = snprintf(path, sizeof(path), "%s%s%s%s",
             ark_config.arkpath, PROFILE_DIR, gameid, PROFILE_EXT);
    if (n < 0 || (unsigned)n >= sizeof(path))
        return -2; /* Path too long */

    return sceIoRemove(path);
}
