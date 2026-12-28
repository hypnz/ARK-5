/*
 * ark_log.c - Global lightweight logger for ARK-5 (SystemControl)
 *
 * Writes to ms0:/ark5.log safely from kernel space:
 *   - Interrupt-protected re-entrancy guard prevents infinite recursion
 *     when logging from IO hooks (exFAT, msstor_cache, USB, etc.).
 *   - Skips writes before sctrlHENIsSystemBooted() so early boot never stalls.
 *   - Auto-rotates (truncates) once ms0:/ark5.log exceeds 64 KB.
 *   - Zero snprintf/varargs usage to keep P1 footprint and stack usage tiny.
 */

#include <string.h>
#include <pspsdk.h>
#include <pspkernel.h>
#include <pspiofilemgr.h>
#include <psputils.h>

#include <systemctrl.h>
#include "ark_log.h"

static volatile int g_in_log = 0;

static int append_str(char *dst, int pos, int cap, const char *s)
{
    if (!s) s = "(null)";
    while (*s && pos < cap - 1) {
        dst[pos++] = *s++;
    }
    dst[pos] = '\0';
    return pos;
}

static int append_u32_dec(char *dst, int pos, int cap, u32 val)
{
    char tmp[12];
    int n = 0;
    if (val == 0) {
        if (pos < cap - 1) dst[pos++] = '0';
        dst[pos] = '\0';
        return pos;
    }
    while (val > 0 && n < 10) {
        tmp[n++] = (char)('0' + (val % 10));
        val /= 10;
    }
    while (n > 0 && pos < cap - 1) {
        dst[pos++] = tmp[--n];
    }
    dst[pos] = '\0';
    return pos;
}

static int append_u32_hex(char *dst, int pos, int cap, u32 val)
{
    static const char hex[] = "0123456789ABCDEF";
    pos = append_str(dst, pos, cap, "0x");
    for (int i = 0; i < 8 && pos < cap - 1; i++) {
        dst[pos++] = hex[(val >> (28 - i * 4)) & 0xF];
    }
    dst[pos] = '\0';
    return pos;
}

static void write_log_line(const char *line, int len)
{
    if (len <= 0)
        return;

    /* Never touch ms0: before the system has finished booting */
    if (!sctrlHENIsSystemBooted())
        return;

    /* Atomic re-entrancy guard (prevents recursion from exfat/mscache hooks) */
    int intr = sceKernelCpuSuspendIntr();
    if (g_in_log) {
        sceKernelCpuResumeIntr(intr);
        return;
    }
    g_in_log = 1;
    sceKernelCpuResumeIntr(intr);

    u32 k1 = pspSdkSetK1(0);

    int flags = PSP_O_WRONLY | PSP_O_CREAT | PSP_O_APPEND;
    SceIoStat st;
    if (sceIoGetstat(ARK_LOG_PATH, &st) >= 0 && st.st_size >= ARK_LOG_MAX_SIZE) {
        flags = PSP_O_WRONLY | PSP_O_CREAT | PSP_O_TRUNC;
    }

    SceUID fd = sceIoOpen(ARK_LOG_PATH, flags, 0777);
    if (fd >= 0) {
        sceIoWrite(fd, line, len);
        sceIoClose(fd);
    }

    pspSdkSetK1(k1);

    intr = sceKernelCpuSuspendIntr();
    g_in_log = 0;
    sceKernelCpuResumeIntr(intr);
}

void sctrlArkLog(const char *tag, const char *msg)
{
    char line[192];
    int pos = 0;
    u32 ms = sceKernelGetSystemTimeLow() / 1000;

    pos = append_str(line, pos, sizeof(line), "[");
    pos = append_u32_dec(line, pos, sizeof(line), ms);
    pos = append_str(line, pos, sizeof(line), "] [");
    pos = append_str(line, pos, sizeof(line), tag ? tag : "ARK");
    pos = append_str(line, pos, sizeof(line), "] ");
    pos = append_str(line, pos, sizeof(line), msg ? msg : "");
    pos = append_str(line, pos, sizeof(line), "\n");

    write_log_line(line, pos);
}

void sctrlArkLogHex(const char *tag, const char *label, u32 val)
{
    char line[192];
    int pos = 0;
    u32 ms = sceKernelGetSystemTimeLow() / 1000;

    pos = append_str(line, pos, sizeof(line), "[");
    pos = append_u32_dec(line, pos, sizeof(line), ms);
    pos = append_str(line, pos, sizeof(line), "] [");
    pos = append_str(line, pos, sizeof(line), tag ? tag : "ARK");
    pos = append_str(line, pos, sizeof(line), "] ");
    pos = append_str(line, pos, sizeof(line), label ? label : "val");
    pos = append_str(line, pos, sizeof(line), "=");
    pos = append_u32_hex(line, pos, sizeof(line), val);
    pos = append_str(line, pos, sizeof(line), "\n");

    write_log_line(line, pos);
}
