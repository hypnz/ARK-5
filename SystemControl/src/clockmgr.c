/*
 * Smart CPU Clock Manager for ARK-5
 *
 * Detects the current app context (VSH, game, homebrew, POPS) and applies
 * the appropriate clock profile from SEConfigARK.  When battery_step_down
 * is enabled, reduces clock speed to 222/111 MHz if the battery is below
 * 20% and the PSP is not on AC power.
 *
 * Clock profiles use the cpubus_clocks enum values:
 *   CPU_BUS_CLOCK_DEFAULT (0) = no change (let the app decide)
 *   CPU_BUS_CLOCK_133     = 133/66 MHz (power saving)
 *   CPU_BUS_CLOCK_222     = 222/111 MHz (default PSP speed)
 *   CPU_BUS_CLOCK_333     = 333/166 MHz (max official)
 *   CPU_BUS_CLOCK_383..443 = overclock (handled by overclock.c)
 *   CPU_BUS_CLOCK_CUSTOM  = use custom_cpu_clock / custom_bus_clock
 *
 * Integration:
 *   - syspatch.c calls clockmgrInit() after sctrlHENIsSystemBooted()
 *   - Replaces the static switch on se_config.cpubus_clock when
 *     clockmgr_enabled is set
 *
 * This file is part of PRO CFW.
 *
 * PRO CFW is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#include <string.h>
#include <pspsdk.h>
#include <pspkernel.h>
#include <pspinit.h>
#include <psppower.h>

#include <systemctrl.h>
#include <systemctrl_se.h>

#include "clockmgr.h"

extern SEConfigARK se_config;

/* ------------------------------------------------------------------ */
/*  Context detection                                                  */
/* ------------------------------------------------------------------ */

int clockmgrDetectContext(void)
{
    int keyconfig = sceKernelInitKeyConfig();
    int apitype   = sceKernelInitApitype();

    /* PS1 emulation (POPS) */
    if (keyconfig == PSP_INIT_KEYCONFIG_POPS)
        return CLOCKMGR_CTX_POPS;

    /* XMB / Visual Shell */
    if (keyconfig == PSP_INIT_KEYCONFIG_VSH)
        return CLOCKMGR_CTX_VSH;

    /* Game or homebrew — distinguish by apitype */
    if (keyconfig == PSP_INIT_KEYCONFIG_GAME) {
        /*
         * Apitype ranges for game-mode boots:
         *   0x110..0x119 = EBOOT / homebrew from MS or EF
         *   0x120..0x126 = UMD (real disc or ISO/CSO emulation)
         *
         * Anything outside those ranges in GAME keyconfig is treated
         * as a retail game to be safe.
         */
        if (apitype == 0x140 || apitype == 0x141 ||
            apitype == 0x151 || apitype == 0x152 ||
            (apitype >= 0x110 && apitype <= 0x119))
            return CLOCKMGR_CTX_HOMEBREW;
        return CLOCKMGR_CTX_GAME;
    }

    /* APP or UPDATER keyconfig — treat like VSH (low priority) */
    return CLOCKMGR_CTX_VSH;
}

/* ------------------------------------------------------------------ */
/*  Clock speed helpers                                                */
/* ------------------------------------------------------------------ */

/*
 * Map a cpubus_clocks enum value to (cpu, bus) pair and call
 * sctrlHENSetSpeed().  Returns 0 on success, -1 if the profile
 * is DEFAULT (no change requested).
 */
static int applyClockEnum(u8 profile)
{
    switch (profile) {
    case CPU_BUS_CLOCK_133:
        sctrlHENSetSpeed(133, 66);
        return 0;
    case CPU_BUS_CLOCK_222:
        sctrlHENSetSpeed(222, 111);
        return 0;
    case CPU_BUS_CLOCK_333:
        sctrlHENSetSpeed(333, 166);
        return 0;
    /* Overclock values — the overclock handler in Compat/PSP/src/overclock.c
     * intercepts sctrlHENSetSpeed and does the PLL manipulation when
     * cpu > 333.  We just request the speed; the handler decides how. */
    case CPU_BUS_CLOCK_383:
        sctrlHENSetSpeed(383, 191);
        return 0;
    case CPU_BUS_CLOCK_403:
        sctrlHENSetSpeed(403, 201);
        return 0;
    case CPU_BUS_CLOCK_423:
        sctrlHENSetSpeed(423, 211);
        return 0;
    case CPU_BUS_CLOCK_443:
        sctrlHENSetSpeed(443, 221);
        return 0;
    case CPU_BUS_CLOCK_CUSTOM:
        if (se_config.custom_cpu_clock > 0 && se_config.custom_bus_clock > 0) {
            sctrlHENSetSpeed(
                se_config.custom_cpu_clock,
                se_config.custom_bus_clock
            );
            return 0;
        }
        return -1;
    case CPU_BUS_CLOCK_DEFAULT:
    default:
        return -1; /* no change */
    }
}

/* ------------------------------------------------------------------ */
/*  Battery-aware throttling                                           */
/* ------------------------------------------------------------------ */

/*
 * Check whether the PSP is running on battery with a low charge.
 * Returns 1 if battery is below CLOCKMGR_LOW_BATTERY_PCT and not
 * plugged in, 0 otherwise.
 *
 * Uses kernel-mode power NIDs — these are always available because
 * scePower_Service is loaded before system boot completes.
 */
static int isBatteryLow(void)
{
    int (*powerIsBatteryExist)(void) =
        (void *)sctrlHENFindFunction("scePower_Service", "scePower", 0x0AFD0D8B);
    int (*powerIsPowerOnline)(void) =
        (void *)sctrlHENFindFunction("scePower_Service", "scePower", 0x87440F5E);
    int (*powerGetBatteryPercent)(void) =
        (void *)sctrlHENFindFunction("scePower_Service", "scePower", 0x2085D15D);

    /* If we can't read battery state, don't throttle */
    if (!powerIsBatteryExist || !powerGetBatteryPercent)
        return 0;

    /* No battery present (dev kit / AC-only) — not "low" */
    if (!powerIsBatteryExist())
        return 0;

    /* On AC power — not "low" even if battery charge is low */
    if (powerIsPowerOnline && powerIsPowerOnline())
        return 0;

    int pct = powerGetBatteryPercent();
    if (pct < 0)       /* error reading — don't throttle */
        return 0;

    return (pct < CLOCKMGR_LOW_BATTERY_PCT) ? 1 : 0;
}

/* ------------------------------------------------------------------ */
/*  Profile application                                                */
/* ------------------------------------------------------------------ */

void clockmgrApplyProfile(int context)
{
    u8 profile;

    /* Pick the profile for this context */
    switch (context) {
    case CLOCKMGR_CTX_VSH:
        profile = se_config.clock_profile_vsh;
        break;
    case CLOCKMGR_CTX_GAME:
        profile = se_config.clock_profile_game;
        break;
    case CLOCKMGR_CTX_HOMEBREW:
        profile = se_config.clock_profile_homebrew;
        break;
    case CLOCKMGR_CTX_POPS:
        profile = se_config.clock_profile_pops;
        break;
    default:
        profile = CPU_BUS_CLOCK_DEFAULT;
        break;
    }

    /* Battery-aware step-down: if enabled and battery is low,
     * override to 222/111 MHz regardless of profile — unless the
     * profile is already at or below 222 MHz.
     *
     * For CUSTOM profiles, check the actual custom_cpu_clock value
     * to avoid forcing the clock UP when CUSTOM is set below 222. */
    if (se_config.battery_step_down && isBatteryLow()) {
        if (profile == CPU_BUS_CLOCK_CUSTOM) {
            /* Only step down if custom speed is above 222 MHz */
            if (se_config.custom_cpu_clock > CLOCKMGR_STEPDOWN_CPU) {
                sctrlHENSetSpeed(CLOCKMGR_STEPDOWN_CPU, CLOCKMGR_STEPDOWN_BUS);
                return;
            }
        } else if (profile != CPU_BUS_CLOCK_DEFAULT &&
                   profile != CPU_BUS_CLOCK_133 &&
                   profile != CPU_BUS_CLOCK_222) {
            sctrlHENSetSpeed(CLOCKMGR_STEPDOWN_CPU, CLOCKMGR_STEPDOWN_BUS);
            return;
        }
    }

    /* Apply the profile (DEFAULT means no change — let the system/app decide) */
    applyClockEnum(profile);
}

/* ------------------------------------------------------------------ */
/*  Initialization                                                     */
/* ------------------------------------------------------------------ */

void clockmgrInit(void)
{
    if (!se_config.clockmgr_enabled)
        return;

    int ctx = clockmgrDetectContext();
    clockmgrApplyProfile(ctx);
}
