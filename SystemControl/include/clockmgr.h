/*
 * Smart CPU Clock Manager for ARK-5
 *
 * Automatically applies per-app-type clock profiles (VSH, game, homebrew, POPS)
 * with battery-aware step-down throttling.
 */

#ifndef CLOCKMGR_H
#define CLOCKMGR_H

#include <psptypes.h>

/* App context types detected by the clock manager */
enum ClockMgrContext {
    CLOCKMGR_CTX_UNKNOWN = 0,
    CLOCKMGR_CTX_VSH,       /* XMB / Visual Shell */
    CLOCKMGR_CTX_GAME,      /* Retail UMD or ISO/CSO game */
    CLOCKMGR_CTX_HOMEBREW,  /* Homebrew EBOOT.PBP */
    CLOCKMGR_CTX_POPS,      /* PS1 emulation via POPS */
};

/* Low battery threshold (percentage) for step-down */
#define CLOCKMGR_LOW_BATTERY_PCT    20

/* Battery step-down clock: 222/111 MHz (default PSP speed) */
#define CLOCKMGR_STEPDOWN_CPU       222
#define CLOCKMGR_STEPDOWN_BUS       111

/*
 * Initialize the smart clock manager.
 * Call from ARKSyspatchOnModuleStart() after system boot is complete.
 * Detects the current app context, checks battery state, and applies
 * the appropriate clock profile from se_config.
 */
void clockmgrInit(void);

/*
 * Detect the current app context from the PSP init apitype/keyconfig.
 * Returns one of the ClockMgrContext enum values.
 */
int clockmgrDetectContext(void);

/*
 * Apply the clock profile for the given context.
 * Reads the profile from se_config and calls sctrlHENSetSpeed().
 * If battery_step_down is enabled and battery is low, applies
 * the step-down speed instead (unless on AC power).
 */
void clockmgrApplyProfile(int context);

#endif /* CLOCKMGR_H */
