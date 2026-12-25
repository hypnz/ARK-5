/*
 * compat_common.h — Shared utilities for all ARK-5 compat layers
 *
 * Functions and macros used by multiple compat layers (PSP, ePSP, ePSX, vPSP)
 * are collected here to eliminate code duplication across syspatch.c files.
 */

#ifndef COMPAT_COMMON_H
#define COMPAT_COMMON_H

#include <systemctrl.h>
#include <systemctrl_se.h>

/*
 * Initialize Memory Stick speed cache based on user config.
 * Shared by ePSP, ePSX, vPSP, and PSP compat layers.
 *
 * @param se  Pointer to the SE config struct (SEConfigARK*)
 */
static inline void compat_init_mscache(SEConfigARK* se)
{
    switch (se->msspeed) {
        case 1:
            sctrlMsCacheInit("ms", MSCACHE_BUFSIZE_MIN);
            break;
        case 2:
            sctrlMsCacheInit("ms", MSCACHE_BUFSIZE_MED);
            break;
        case 3:
            sctrlMsCacheInit("ms", MSCACHE_BUFSIZE_MAX);
            break;
    }
}

/*
 * Configure Inferno ISO cache with Vita-standard defaults.
 * Used by ePSP and vPSP when sceImpose_Driver loads.
 *
 * @param se  Pointer to the SE config struct (SEConfigARK*)
 */
static inline void compat_configure_inferno_cache(SEConfigARK* se)
{
    se->iso_cache_size_kb = 32;
    se->iso_cache_num = 32;
    se->iso_cache_partition = 11;
}

#endif /* COMPAT_COMMON_H */
