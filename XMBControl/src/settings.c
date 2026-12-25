#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <pspsdk.h>
#include <pspkernel.h>

#include <systemctrl_ark.h>
#include <cfwmacros.h>
#include <vshctrl.h>
#include <systemctrl_se.h>

#include "main.h"
#include "settings.h"


extern CFWConfig config;
extern ARKConfig ark_config;
extern SEConfigARK se_config;

List custom_config;

/* Parse a clock profile value string to cpubus_clocks enum */
static u8 xmbParseClockProfile(const char* val){
    if (strcasecmp(val, "default") == 0) return CPU_BUS_CLOCK_DEFAULT;
    if (strcmp(val, "133") == 0)          return CPU_BUS_CLOCK_133;
    if (strcmp(val, "222") == 0)          return CPU_BUS_CLOCK_222;
    if (strcmp(val, "333") == 0)          return CPU_BUS_CLOCK_333;
    if (strcmp(val, "383") == 0)          return CPU_BUS_CLOCK_383;
    if (strcmp(val, "403") == 0)          return CPU_BUS_CLOCK_403;
    if (strcmp(val, "423") == 0)          return CPU_BUS_CLOCK_423;
    if (strcmp(val, "443") == 0)          return CPU_BUS_CLOCK_443;
    if (strcasecmp(val, "custom") == 0)  return CPU_BUS_CLOCK_CUSTOM;
    return CPU_BUS_CLOCK_DEFAULT;
}

/* Map cpubus_clocks enum value to its string name for saving */
const char* clockProfileToStr(u8 profile){
    switch (profile) {
    case CPU_BUS_CLOCK_133:    return "133";
    case CPU_BUS_CLOCK_222:    return "222";
    case CPU_BUS_CLOCK_333:    return "333";
    case CPU_BUS_CLOCK_383:    return "383";
    case CPU_BUS_CLOCK_403:    return "403";
    case CPU_BUS_CLOCK_423:    return "423";
    case CPU_BUS_CLOCK_443:    return "443";
    case CPU_BUS_CLOCK_CUSTOM: return "custom";
    default:                   return "default";
    }
}

static void convertClockConfig(unsigned char cfg, unsigned char value){
    // XMB only
    if (cfg == VSH_ONLY){
        config.clock_vsh = value;
    }
    // XMB and Game
    else if (cfg == ALWAYS_ON){
        config.clock_game = value;
        config.clock_vsh = value;
    }
    // Game only
    else if (cfg != DISABLED){
        config.clock_game = value;
    }
}

static int processConfigLine(char* runlevel, char* path, char* enabled){
    
    int opt = runlevelConvert(runlevel, enabled);

    if (opt == CUSTOM) return 0;

    if (strcasecmp(path, "usbcharge") == 0){
        config.usbcharge = opt;
        return 1;
    }
    else if (strcasecmp(path, "cpuclock:443") == 0){
        convertClockConfig(opt, CPU_BUS_CLOCK_443);
        return 1;
    }
    else if (strcasecmp(path, "cpuclock:423") == 0){
        convertClockConfig(opt, CPU_BUS_CLOCK_423);
        return 1;
    }
    else if (strcasecmp(path, "cpuclock:403") == 0){
        convertClockConfig(opt, CPU_BUS_CLOCK_403);
        return 1;
    }
    else if (strcasecmp(path, "cpuclock:383") == 0){
        convertClockConfig(opt, CPU_BUS_CLOCK_383);
        return 1;
    }
    else if (strcasecmp(path, "cpuclock:333") == 0 || strcasecmp(path, "overclock") == 0){
        convertClockConfig(opt, CPU_BUS_CLOCK_333);
        return 1;
    }
    else if (strcasecmp(path, "cpuclock:222") == 0 || strcasecmp(path, "defaultclock") == 0){
        convertClockConfig(opt, CPU_BUS_CLOCK_222);
        return 1;
    }
    else if (strcasecmp(path, "cpuclock:133") == 0 || strcasecmp(path, "powersave") == 0){
        convertClockConfig(opt, CPU_BUS_CLOCK_133);
        return 1;
    }
    else if (strcasecmp(path, "overclock_cleanup") == 0){
        config.overclock_cleanup = opt;
        return 1;
    }
    else if (strncasecmp(path, "wpa2", 4) == 0){
        char* c = strchr(path, ':');
        if (c != NULL) {
            if (strcasecmp(c+1, "ccmp") == 0) config.wpa2 = 1;
            else if (strcasecmp(c+1, "tkip") == 0) config.wpa2 = 2;
            else if (strcasecmp(c+1, "mixed") == 0) config.wpa2 = 3;
        } else {
            config.wpa2 = opt; // backward compat
        }
        return 1;
    }
    else if (strncasecmp(path, "ssl", 3) == 0){
        char* c = strchr(path, ':');
        if (c != NULL) {
            if (strcasecmp(c+1, "tls12") == 0) config.ssl = 1;
            else if (strcasecmp(c+1, "tls13") == 0) config.ssl = 2;
        } else {
            config.ssl = opt; // backward compat: on=1 (TLS 1.2)
        }
        return 1;
    }
    else if (strcasecmp(path, "certs") == 0){
        config.certs = opt;
        return 1;
    }
    else if (strcasecmp(path, "dns") == 0){
        config.dns = opt;
        return 1;
    }
    else if (strcasecmp(path, "clockmgr") == 0){
        config.clockmgr = opt;
        return 1;
    }
    else if (strncasecmp(path, "clockprofile_vsh:", 17) == 0){
        if (opt != DISABLED)
            config.clockprofile_vsh = xmbParseClockProfile(path + 17);
        return 1;
    }
    else if (strncasecmp(path, "clockprofile_game:", 18) == 0){
        if (opt != DISABLED)
            config.clockprofile_game = xmbParseClockProfile(path + 18);
        return 1;
    }
    else if (strncasecmp(path, "clockprofile_homebrew:", 22) == 0){
        if (opt != DISABLED)
            config.clockprofile_homebrew = xmbParseClockProfile(path + 22);
        return 1;
    }
    else if (strncasecmp(path, "clockprofile_pops:", 18) == 0){
        if (opt != DISABLED)
            config.clockprofile_pops = xmbParseClockProfile(path + 18);
        return 1;
    }
    else if (strcasecmp(path, "battery_step_down") == 0){
        config.battery_step_down = opt;
        return 1;
    }
    else if (strcasecmp(path, "exfat") == 0){
        config.exfat = opt;
        return 1;
    }
    else if (strcasecmp(path, "fps_patch") == 0){
        config.fps_patch = opt;
        return 1;
    }
    else if (strcasecmp(path, "brick_protect") == 0){
        config.brick_protect = opt;
        return 1;
    }
    else if (strcasecmp(path, "launcher") == 0){
        config.launcher = opt;
        return 1;
    }
    else if (strcasecmp(path, "disablepause") == 0){
        config.disablepause = opt;
        return 1;
    }
    else if (strcasecmp(path, "highmem") == 0){
        config.highmem = (opt)? HIGHMEM_DEFAULT_USE : HIGHMEM_FORCE_OFF;
        return 1;
    }
    else if (strcasecmp(path, "highmem:auto") == 0){
        config.highmem = HIGHMEM_AUTO_USE;
        return 1;
    }
    else if (strcasecmp(path, "highmem:force16") == 0){
        config.highmem = HIGHMEM_FORCE_16;
        return 1;
    }
    else if (strcasecmp(path, "highmem:forcemax") == 0){
        config.highmem = HIGHMEM_FORCE_MAX;
        return 1;
    }
    else if (strcasecmp(path, "mscache") == 0 || strcasecmp(path, "mscache:4k") == 0){
        config.mscache = (opt)?1:0;
        return 1;
    }
    else if (strcasecmp(path, "mscache:8k") == 0){
        config.mscache = (opt)?2:0;
        return 1;
    }
    else if (strcasecmp(path, "mscache:16k") == 0){
        config.mscache = (opt)?3:0;
        return 1;
    }
    else if (strncasecmp(path, "overclockvalues:", 16) == 0){
        char* c = strchr(path, ':');
        if (strcasecmp(c+1, "auto") == 0) config.overclock_table = 0;
        else if (strcasecmp(c+1, "table1") == 0) config.overclock_table = 1;
        else if (strcasecmp(c+1, "table2") == 0) config.overclock_table = 2;
        return 1;
    }
    else if (strncasecmp(path, "infernocache", 12) == 0){
        char* c = strchr(path, ':');
        FIX_BOOLEAN(opt);
        config.infernocache = opt;
        if (opt && c){
            if (strcasecmp(c+1, "lru") == 0) config.infernocache = 1;
            else if (strcasecmp(c+1, "rr") == 0) config.infernocache = 2;
        }
        return 1;
    }
    else if (strcasecmp(path, "oldplugin") == 0){
        config.oldplugin = opt;
        return 1;
    }
    else if (strncasecmp(path, "skiplogos", 9) == 0){
        char* c = strchr(path, ':');
        FIX_BOOLEAN(opt);
        config.skiplogos = opt;
        if (opt && c){
            if (strcasecmp(c+1, "gameboot") == 0) config.skiplogos = 2;
            else if (strcasecmp(c+1, "coldboot") == 0) config.skiplogos = 3;
        }
        return 1;
    }
    else if (strncasecmp(path, "hidepics", 8) == 0){
        char* c = strchr(path, ':');
        FIX_BOOLEAN(opt);
        config.hidepics = opt;
        if (opt && c){
            if (strcasecmp(c+1, "pic0") == 0) config.hidepics = 2;
            else if (strcasecmp(c+1, "pic1") == 0) config.hidepics = 3;
        }
        return 1;
    }
    else if (strcasecmp(path, "hibblock") == 0){
        config.hibblock = opt;
        return 1;
    }
    else if (strcasecmp(path, "hidemac") == 0){
        config.hidemac = opt;
        return 1;
    }
    else if (strcasecmp(path, "hidedlc") == 0){
        config.hidedlc = opt;
        return 1;
    }
    else if (strcasecmp(path, "noled") == 0){
        config.noled = opt;
        return 1;
    }
    else if (strcasecmp(path, "noumd") == 0){
        config.noumd = opt;
        return 1;
    }
    else if (strcasecmp(path, "deadef") == 0){
        config.deadef = opt;
        return 1;
    }
    else if (strcasecmp(path, "noanalog") == 0){
        config.noanalog = opt;
        return 1;
    }
    else if (strcasecmp(path, "vitamute") == 0){
        config.vitamute = opt;
        return 1;
    }
    else if (strcasecmp(path, "qaflags") == 0){
        config.qaflags = opt;
        return 1;
    }
    else if (strncasecmp(path, "region_", 7) == 0){
        char* c = strchr(path, '_')+1;
        if (strcasecmp(c, "us") == 0){
            config.umdregion = (opt)?1:0;
        }
        else if (strcasecmp(c, "eu") == 0){
            config.umdregion = (opt)?2:0;
        }
        else if (strcasecmp(c, "jp") == 0){
            config.umdregion = (opt)?3:0;
        }
        return 1;
    }
    else if (strncasecmp(path, "fakeregion_", 11) == 0){
        int r = atoi(path+11);
        config.vshregion = (opt)?r:0;
        return 1;
    }
    return 0;
}

static void processCustomConfig(char* line){
    add_list(&custom_config, line);
}

void list_cleaner(void* item){
    free(item);
}

void loadSettings(){
    memset(&config, 0, sizeof(config));
    clear_list(&custom_config, &list_cleaner);

    char path[ARK_PATH_SIZE];
    snprintf(path, sizeof(path), "%s%s", ark_config.arkpath, ARK_SETTINGS);
    SceUID check = sceIoOpen(path, PSP_O_RDONLY, 0);
    if(check < 0) {
        strncpy(path, ARK_SETTINGS_FLASH, sizeof(path));
        path[sizeof(path)-1] = '\0';
    }
    else {
        sceIoClose(check);
    }


    ProcessConfigFile(path, &processConfigLine, &processCustomConfig);

    u32 btn_value;
    vctrlGetRegistryValue("/CONFIG/SYSTEM/XMB", "button_assign", &btn_value);
    
    config.confirmbtn = btn_value;
    config.usbdevice = se_config.usbdevice;
    config.usbreadonly = se_config.usbdevice_rdonly;
    FIX_BOOLEAN(config.usbcharge);
    FIX_BOOLEAN(config.launcher);
    FIX_BOOLEAN(config.disablepause);
    FIX_BOOLEAN(config.oldplugin);
    FIX_BOOLEAN(config.hibblock);
    FIX_BOOLEAN(config.hidemac);
    FIX_BOOLEAN(config.hidedlc);
    FIX_BOOLEAN(config.noumd);
    FIX_BOOLEAN(config.deadef);
    FIX_BOOLEAN(config.noanalog);
    FIX_BOOLEAN(config.noled);
    FIX_BOOLEAN(config.vitamute);
    FIX_BOOLEAN(config.qaflags);
    if (config.wpa2 > 3) config.wpa2 = 1; // clamp to valid mode range 0-3
    if (config.ssl > 2) config.ssl = 0;  // clamp invalid to OFF (safe default)
    FIX_BOOLEAN(config.certs);
    FIX_BOOLEAN(config.dns);
    FIX_BOOLEAN(config.clockmgr);
    if (config.clockprofile_vsh > CPU_BUS_CLOCK_CUSTOM) config.clockprofile_vsh = CPU_BUS_CLOCK_DEFAULT;
    if (config.clockprofile_game > CPU_BUS_CLOCK_CUSTOM) config.clockprofile_game = CPU_BUS_CLOCK_DEFAULT;
    if (config.clockprofile_homebrew > CPU_BUS_CLOCK_CUSTOM) config.clockprofile_homebrew = CPU_BUS_CLOCK_DEFAULT;
    if (config.clockprofile_pops > CPU_BUS_CLOCK_CUSTOM) config.clockprofile_pops = CPU_BUS_CLOCK_DEFAULT;
    FIX_BOOLEAN(config.battery_step_down);
    FIX_BOOLEAN(config.exfat);
    FIX_BOOLEAN(config.fps_patch);
    FIX_BOOLEAN(config.brick_protect);
    FIX_BOOLEAN(config.overclock_cleanup);
}

static void processSetting(int fd, char* line, char* name, int setting){
    switch (setting){
    default:
    case DISABLED:            snprintf(line, LINE_BUFFER_SIZE, "always, %s, off\n", name);  break;
    case ALWAYS_ON:           snprintf(line, LINE_BUFFER_SIZE, "always, %s, on\n", name);   break;
    case GAME_ONLY:           snprintf(line, LINE_BUFFER_SIZE, "game, %s, on\n", name);     break;
    case UMD_ONLY:            snprintf(line, LINE_BUFFER_SIZE, "umd, %s, on\n", name);      break;
    case HOMEBREW_ONLY:       snprintf(line, LINE_BUFFER_SIZE, "homebrew, %s, on\n", name); break;
    case POPS_ONLY:           snprintf(line, LINE_BUFFER_SIZE, "pops, %s, on\n", name);     break;
    case VSH_ONLY:            snprintf(line, LINE_BUFFER_SIZE, "vsh, %s, on\n", name);      break;
    case LAUNCHER_ONLY:       snprintf(line, LINE_BUFFER_SIZE, "launcher, %s, on\n", name); break;
    }
    sceIoWrite(fd, line, strlen(line));
}

static void saveClockSetting(int output, char* category, int opt){
    if (opt){
        sceIoWrite(output, category, strlen(category));
        sceIoWrite(output, ", ", 2);
        switch (opt){
            case CPU_BUS_CLOCK_133: sceIoWrite(output, "cpuclock:133, on\n", 17); break;
            case CPU_BUS_CLOCK_222: sceIoWrite(output, "cpuclock:222, on\n", 17); break;
            case CPU_BUS_CLOCK_333: sceIoWrite(output, "cpuclock:333, on\n", 17); break;
            case CPU_BUS_CLOCK_383: sceIoWrite(output, "cpuclock:383, on\n", 17); break;
            case CPU_BUS_CLOCK_403: sceIoWrite(output, "cpuclock:403, on\n", 17); break;
            case CPU_BUS_CLOCK_423: sceIoWrite(output, "cpuclock:423, on\n", 17); break;
            case CPU_BUS_CLOCK_443: sceIoWrite(output, "cpuclock:443, on\n", 17); break;
            default: sceIoWrite(output, "cpuclock:333, off\n", 18); break;
        }
    }
}

void saveSettings(){

    char path[ARK_PATH_SIZE];
    snprintf(path, sizeof(path), "%s%s", ark_config.arkpath, ARK_SETTINGS);

    int fd = sceIoOpen(path, PSP_O_WRONLY | PSP_O_CREAT | PSP_O_TRUNC, 0777);

    if (fd < 0){
        strncpy(path, ARK_SETTINGS_FLASH, sizeof(path));
        path[sizeof(path)-1] = '\0';
        fd = sceIoOpen(path, PSP_O_WRONLY | PSP_O_CREAT | PSP_O_TRUNC, 0777);
    }

    char* line = malloc(LINE_BUFFER_SIZE);

    processSetting(fd, line, "usbcharge", config.usbcharge);

    if (config.clock_game == config.clock_vsh){
        // save both at once
        saveClockSetting(fd, "always", config.clock_game);
    }
    else {
        // Save CPU Clock in-game
        saveClockSetting(fd, "game", config.clock_game);
        // Save CPU Clock in-vsh
        saveClockSetting(fd, "vsh", config.clock_vsh);
    }

    switch (config.overclock_table){
        case 0: processSetting(fd, line, "overclockvalues:auto", 1); break;
        case 1: processSetting(fd, line, "overclockvalues:table1", 1); break;
        case 2: processSetting(fd, line, "overclockvalues:table2", 1); break;
    }
    processSetting(fd, line, "overclock_cleanup", config.overclock_cleanup);

    switch (config.wpa2){
        case 0: processSetting(fd, line, "wpa2", 0); break;
        case 1: processSetting(fd, line, "wpa2:ccmp", 1); break;
        case 2: processSetting(fd, line, "wpa2:tkip", 1); break;
        case 3: processSetting(fd, line, "wpa2:mixed", 1); break;
    }
    switch (config.ssl){
        case 0: processSetting(fd, line, "ssl", 0); break;
        case 1: processSetting(fd, line, "ssl:tls12", 1); break;
        case 2: processSetting(fd, line, "ssl:tls13", 1); break;
    }
    processSetting(fd, line, "certs", config.certs);
    processSetting(fd, line, "dns", config.dns);
    processSetting(fd, line, "clockmgr", config.clockmgr);
    if (config.clockprofile_vsh != CPU_BUS_CLOCK_DEFAULT){
        snprintf(line, LINE_BUFFER_SIZE, "always, clockprofile_vsh:%s, on\n", clockProfileToStr(config.clockprofile_vsh));
        sceIoWrite(fd, line, strlen(line));
    }
    if (config.clockprofile_game != CPU_BUS_CLOCK_DEFAULT){
        snprintf(line, LINE_BUFFER_SIZE, "always, clockprofile_game:%s, on\n", clockProfileToStr(config.clockprofile_game));
        sceIoWrite(fd, line, strlen(line));
    }
    if (config.clockprofile_homebrew != CPU_BUS_CLOCK_DEFAULT){
        snprintf(line, LINE_BUFFER_SIZE, "always, clockprofile_homebrew:%s, on\n", clockProfileToStr(config.clockprofile_homebrew));
        sceIoWrite(fd, line, strlen(line));
    }
    if (config.clockprofile_pops != CPU_BUS_CLOCK_DEFAULT){
        snprintf(line, LINE_BUFFER_SIZE, "always, clockprofile_pops:%s, on\n", clockProfileToStr(config.clockprofile_pops));
        sceIoWrite(fd, line, strlen(line));
    }
    processSetting(fd, line, "battery_step_down", config.battery_step_down);
    processSetting(fd, line, "exfat", config.exfat);
    processSetting(fd, line, "fps_patch", config.fps_patch);
    processSetting(fd, line, "brick_protect", config.brick_protect);
    processSetting(fd, line, "launcher", config.launcher);
    switch (config.highmem){
        case HIGHMEM_FORCE_OFF:    processSetting(fd, line, "highmem", 0); break;
        case HIGHMEM_DEFAULT_USE:  processSetting(fd, line, "highmem", 1); break;
        case HIGHMEM_AUTO_USE:     processSetting(fd, line, "highmem:auto", 1); break;
        case HIGHMEM_FORCE_16:    processSetting(fd, line, "highmem:force16", 1); break;
        case HIGHMEM_FORCE_MAX:    processSetting(fd, line, "highmem:forcemax", 1); break;
    }
    switch (config.mscache){
        case 0: processSetting(fd, line, "mscache", 0); break;
        case 1: processSetting(fd, line, "mscache:4k", 1); break;
        case 2: processSetting(fd, line, "mscache:8k", 1); break;
        case 3: processSetting(fd, line, "mscache:16k", 1); break;
    }
    switch (config.infernocache){
        case 0: processSetting(fd, line, "infernocache", 0); break;
        case 1: processSetting(fd, line, "infernocache:lru", 1); break;
        case 2: processSetting(fd, line, "infernocache:rr", 1); break;
    }
    processSetting(fd, line, "disablepause", config.disablepause);
    processSetting(fd, line, "oldplugin", config.oldplugin);
    processSetting(fd, line, "hibblock", config.hibblock);
    switch (config.skiplogos){
        case 0: processSetting(fd, line, "skiplogos", 0); break;
        case 1: processSetting(fd, line, "skiplogos", 1); break;
        case 2: processSetting(fd, line, "skiplogos:gameboot", 1); break;
        case 3: processSetting(fd, line, "skiplogos:coldboot", 1); break;
    }
    switch (config.hidepics){
        case 0: processSetting(fd, line, "hidepics", 0); break;
        case 1: processSetting(fd, line, "hidepics", 1); break;
        case 2: processSetting(fd, line, "hidepics:pic0", 1); break;
        case 3: processSetting(fd, line, "hidepics:pic1", 1); break;
    }
    processSetting(fd, line, "hidemac", config.hidemac);
    processSetting(fd, line, "hidedlc", config.hidedlc);
    processSetting(fd, line, "noled", config.noled);
    processSetting(fd, line, "noumd", config.noumd);
    processSetting(fd, line, "deadef", config.deadef);
    processSetting(fd, line, "noanalog", config.noanalog);
    processSetting(fd, line, "vitamute", config.vitamute);
    processSetting(fd, line, "qaflags", config.qaflags);
    switch (config.umdregion){
        case 1: processSetting(fd, line, "region_us", VSH_ONLY); break;
        case 2: processSetting(fd, line, "region_eu", VSH_ONLY); break;
        case 3: processSetting(fd, line, "region_jp", VSH_ONLY); break;
    }
    if (config.vshregion > 0){
        char tmp[64];
        snprintf(tmp, sizeof(tmp), "fakeregion_%d", config.vshregion);
        processSetting(fd, line, tmp, VSH_ONLY);
    }

    for (int i=0; i<custom_config.count; i++){
        sceIoWrite(fd, custom_config.table[i], strlen(custom_config.table[i]));
        sceIoWrite(fd, "\n", 1);
    }

    sceIoClose(fd);

    free(line);
}
