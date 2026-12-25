#include <string.h>
#include <pspsdk.h>

#include <cfwmacros.h>
#include <pspmacros.h>

// Maximum number of MIPS instructions to scan before giving up.
// KERNEL_SIZE (4 MB) / 4 bytes per instruction = 1M instructions.
// This prevents infinite loops if a pattern is not found in the
// expected module text section.
#define MAX_SCAN_INSTRUCTIONS (KERNEL_SIZE / 4)

u32 sctrlHENFindJALGeneric(u32 addr, int reversed, int skip){
    if (addr != 0)
    {
        int add = 4;
        if (reversed)
            add = -4;
        u32 count = 0;
        for (; count < MAX_SCAN_INSTRUCTIONS; addr += add, count++) {
            if ((_lw(addr) >= 0x0C000000) && (_lw(addr) < 0x10000000)){
                if (skip == 0)
                    return (((_lw(addr) & 0x03FFFFFF) << 2) | 0x80000000);
                else
                    skip--;
            }
        }
    }

    return 0;
}

u32 sctrlHENFindFirstBEQ(u32 addr){
    if (addr == 0) return 0;
    u32 count;
    for (count = 0; count < MAX_SCAN_INSTRUCTIONS; addr += 4, count++){
        if ((_lw(addr) & 0xFC000000) == 0x10000000)
            return addr;
    }
    return 0;
}

u32 sctrlHENFindRefInGlobals(char* libname, u32 addr, u32 ptr){
    u32 limit = KERNEL_SIZE;

    // Phase 1: scan for the library name string (byte-aligned)
    while (strcmp(libname, (char*)addr)) {
        addr++;
        if (--limit == 0) return 0;
    }

    if (addr % 4)
        addr &= -0x4; // align to 4 bytes

    // Phase 2: scan for the pointer value (word-aligned)
    for (limit = 0; limit < MAX_SCAN_INSTRUCTIONS; limit++) {
        addr += 4;
        if (_lw(addr) == ptr)
            return addr;
    }

    return 0;
}
