/*
Copyright (c) 2025 m-c/d & Acid_Snake

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the “Software”),
to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense,
and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED “AS IS”, WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM,
DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE
OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
*/

#include <psppower.h>
#include <pspdisplay.h>
#include <pspkernel.h>
#include <pspsdk.h>
#include <pspgu.h>
#include <pspgum.h>
#include <psputilsforkernel.h>

#include <cfwmacros.h>
#include <systemctrl.h>
#include <vshctrl.h>
#include <kubridge.h>

#include "vshgfx.h"


#define BUF_WIDTH               512

/* 8KB display list for GU-accelerated drawing API (static to avoid per-frame malloc, sized for PSP-1000 VSH RAM) */
static u8 __attribute__((aligned(64))) gfx_display_list[8192];

/* Static GE context — avoids memalign/free inside suspended interrupts
 * (the previous per-frame malloc could deadlock, and a NULL return
 * after sceKernelCpuSuspendIntr caused a hard lock). */
static PspGeContext __attribute__((aligned(64))) ge_context;

static SctrlFunctionPatchData display_patch;
static int (*prevDisplaySetFrameBuf)(void*, int, int, int) = NULL;

extern int vshmenu_running;
extern void (*vshmenu_draw)(void* frame);
extern void vshcube_draw(void* frame);


static int vshDisplaySetFrameBuf(void *frameBuf, int bufferwidth, int pixelformat, int sync) {  
    void* frame = (void*)(0x1fffffff & (u32)frameBuf);

    if (frame && vshmenu_running){
        /* Lazily initialize vshgfx font texture with interrupts enabled (idempotent) */
        vshgfx_init();
        int intr = sceKernelCpuSuspendIntr();
        // save context
        int state = sceKernelSuspendDispatchThread();
        sceGeSaveContext(&ge_context);
        // draw using static 8KB display list
        sceGuStart(GU_DIRECT, gfx_display_list);
        sceGuDrawBuffer(GU_PSM_8888, frame, BUF_WIDTH);
        // 2D drawing API: begin → plugin draw → end
        vshgfx_begin();
        if (vshmenu_draw){
            vshmenu_draw(frame);
        }
        vshgfx_end();
        // 3D cube drawing (sets its own GU state)
        vshcube_draw(frame);
        // sync
        {
            u32 a=0xffff;
            while(--a) {__asm__("nop; sync");}
        }
        sceGuFinish();
        sceGuSync(GU_SYNC_FINISH, GU_SYNC_WHAT_DONE);
        // restore context
        sceKernelResumeDispatchThread(state);
        sceGeRestoreContext(&ge_context);
        sceKernelCpuResumeIntrWithSync(intr);
    }

    return prevDisplaySetFrameBuf(frameBuf, bufferwidth, pixelformat, sync);
}

int vshgu_init() {
    sceGuInit();
    sceGuDisplay(GU_FALSE);

    void* func_addr = (void*)sctrlHENFindFunction("sceDisplay_Service", "sceDisplay", 0x289D82FE);
    sctrlHENHijackFunction(&display_patch, func_addr, vshDisplaySetFrameBuf, (void**)&prevDisplaySetFrameBuf);

    return 0;
}
