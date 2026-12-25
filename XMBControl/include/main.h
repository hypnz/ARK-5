/*
    6.39 TN-A, XmbControl
    Copyright (C) 2011, Total_Noob
    Copyright (C) 2011, Frostegater

    main.h: XmbControl main header file
    
    This program is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with this program.  If not, see <http://www.gnu.org/licenses/>.
*/

#ifndef __MAIN_H__
#define __MAIN_H__

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <systemctrl_ark.h>
#include <rebootexconfig.h>
#include <systemctrl.h>
#include <systemctrl_se.h>

#define STAR "★"
#define WSTAR L"★"

#define sysconf_console_id 4
#define sysconf_console_action 2
#define sysconf_console_action_arg 2

enum {
    sysconf_config_action_arg = 0x1000,
    sysconf_plugins_action_arg = 0x1002,
    sysconf_custom_launcher_arg = 0x1003,
    sysconf_custom_app_arg = 0x1004,
    sysconf_tm_action_arg = 0x1005,
};

typedef struct
{
    u32 magic;
    u8 sysopt;
    u8 usbdevice;
    u8 usbreadonly;
    u8 usbcharge;
    u8 clock_game;
    u8 clock_vsh;
    u8 overclock_table;
    u8 overclock_cleanup;
    u8 wpa2; // 0=off, 1=WPA2-AES/CCMP, 2=WPA2-TKIP, 3=WPA2-Mixed
    u8 ssl;  // 0=off (TLS 1.0), 1=TLS 1.2, 2=TLS 1.3
    u8 certs; // 0=off (original expired certs), 1=use updated root CAs
    u8 dns; // 0=off, 1=DNS override for fan-run game servers
    u8 clockmgr; // 0=off, 1=Smart CPU clock manager enabled
    u8 clockprofile_vsh; // cpubus_clocks enum for VSH
    u8 clockprofile_game; // cpubus_clocks enum for games
    u8 clockprofile_homebrew; // cpubus_clocks enum for homebrew
    u8 clockprofile_pops; // cpubus_clocks enum for POPS
    u8 battery_step_down; // 0=off, 1=step down clock on low battery
    u8 exfat; // 0=off, 1=exFAT filesystem support
    u8 fps_patch; // 0=off, 1=60fps patch auto-apply
    u8 brick_protect; // 0=off, 1=global brick protection
    u8 launcher;
    u8 highmem;
    u8 mscache;
    u8 infernocache;
    u8 disablepause;
    u8 oldplugin;
    u8 hibblock;
    u8 skiplogos;
    u8 hidepics;
    u8 hidemac;
    u8 hidedlc;
    u8 noled;
    u8 noumd;
    u8 deadef;
    u8 noanalog;
    u8 vitamute;
    u8 umdregion;
    u8 vshregion;
    u8 confirmbtn;
    u8 qaflags;
    u8 import_plugins;
    u8 activate_codecs;
    u8 convert_battery;
    u8 delete_go_pause;
    u8 reset_settings;
    u8 save_game_profile;
    u8 delete_game_profile;
} CFWConfig;

// TODO: send some of these to pspsdk
typedef struct
{
    char text[48];
    int play_sound;
    int action;
    int action_arg;
} SceContextItem;

typedef struct
{
    int id;
    int relocate;
    int action;
    int action_arg;
    SceContextItem *context;
    char *subtitle;
    int unk;
    char play_sound;
    char memstick;
    char umd_icon;
    char image[4];
    char image_shadow[4];
    char image_glow[4];
    char text[0x25];
} SceVshItem;

typedef struct
{
    void *unk;
    int id;
    char *regkey;
    char *text;
    char *subtitle;
    char *page;
} SceSysconfItem;

typedef struct
{
    u8 id;
    u8 type;
    u16 unk1;
    u32 label;
    u32 param;
    u32 first_child;
    int child_count;
    u32 next_entry;
    u32 prev_entry;
    u32 parent;
    u32 unknown[2];
} SceRcoEntry;

extern int psp_model;
extern ARKConfig ark_config;
extern SEConfigARK se_config;
extern RebootexConfigARK rebootex_config;
extern STMOD_HANDLER previous;

int vshgu_init();
int vshcube_init();
void findAllTranslatableStrings();
int OnModuleStart(SceModule *mod);

char * strtrim(char * text);

wchar_t* scePafGetText(void *, char *);
int PAF_Resource_GetPageNodeByID(void *, char *, SceRcoEntry **);
int PAF_Resource_ResolveRefWString(void *, u32 *, int *, char **, int *);

int vshGetRegistryValue(u32 *, char *, void *, int , int *);
int vshSetRegistryValue(u32 *, char *, int , int *);

int sceVshCommonGuiBottomDialog(void *a0, void *a1, void *a2, int (* cancel_handler)(), void *t0, void *t1, int (* handler)(), void *t3);

void patchVshClock(u32 addr);

#endif
