#include <stdio.h>
#include <string.h>
#include <pspkernel.h>
#include <pspidstorage.h>
#include <pspsysmem_kernel.h>

#include <systemctrl.h>
#include <cfwmacros.h>

#include "libertas.h"

// Credits to @Moment (original WPA2-CCMP patch)
// Extended with TKIP and Mixed mode support

static unsigned char wpa2_seed[] = {
    0x5c, 0xf7, 0x15, 0x51, 0xa2, 0x56, 0x46, 0x30,
    0x25, 0xe2, 0x80, 0x43, 0x8a, 0xf5, 0x74, 0xdc,
    0xd8, 0xaf, 0xe6, 0x2e, 0xca, 0xab, 0x52, 0x8f,
    0x8a, 0x11, 0x93, 0x07, 0x74, 0x54, 0x12, 0xf7
};

// RSN IE: WPA2-PSK with AES/CCMP only (original)
// Version 1, Group=CCMP, 1 Pairwise=CCMP, 1 AKM=PSK
static const unsigned char rsn_info_ccmp[] = {
    0x01, 0x00,                   // RSN Version 1
    0x00, 0x0f, 0xac, 0x04,       // Group Cipher: CCMP (AES)
    0x01, 0x00,                   // Pairwise Cipher Count: 1
    0x00, 0x0f, 0xac, 0x04,       // Pairwise Cipher: CCMP (AES)
    0x01, 0x00,                   // AKM Count: 1
    0x00, 0x0f, 0xac, 0x02,       // AKM: PSK
    0x00, 0x00                    // RSN Capabilities
};

// RSN IE: WPA2-PSK with TKIP only
// Version 1, Group=TKIP, 1 Pairwise=TKIP, 1 AKM=PSK
static const unsigned char rsn_info_tkip[] = {
    0x01, 0x00,                   // RSN Version 1
    0x00, 0x0f, 0xac, 0x02,       // Group Cipher: TKIP
    0x01, 0x00,                   // Pairwise Cipher Count: 1
    0x00, 0x0f, 0xac, 0x02,       // Pairwise Cipher: TKIP
    0x01, 0x00,                   // AKM Count: 1
    0x00, 0x0f, 0xac, 0x02,       // AKM: PSK
    0x00, 0x00                    // RSN Capabilities
};

// RSN IE: WPA2-PSK Mixed (TKIP + CCMP)
// Version 1, Group=TKIP, 2 Pairwise=CCMP+TKIP, 1 AKM=PSK
static const unsigned char rsn_info_mixed[] = {
    0x01, 0x00,                   // RSN Version 1
    0x00, 0x0f, 0xac, 0x02,       // Group Cipher: TKIP
    0x02, 0x00,                   // Pairwise Cipher Count: 2
    0x00, 0x0f, 0xac, 0x04,       // Pairwise Cipher 1: CCMP (AES)
    0x00, 0x0f, 0xac, 0x02,       // Pairwise Cipher 2: TKIP
    0x01, 0x00,                   // AKM Count: 1
    0x00, 0x0f, 0xac, 0x02,       // AKM: PSK
    0x00, 0x00                    // RSN Capabilities
};

// Minimum text segment size required for safe patching.
// Highest write: 0x11DA8 + 24 (mixed RSN IE) = 0x11DC0
#define WPA2_PATCH_MIN_TEXT_SIZE  0x11E00

// Instruction encoding masks for signature verification.
// We verify the opcode and register fields (upper 16 bits) of instructions
// at key patch offsets to confirm we're in the right code region.
// This catches wrong module versions without needing exact WPA1 immediate values.
// addiu $a1, $zero, <imm> = 0x2405XXXX (header length)
// addiu $t9, $zero, <imm> = 0x2419XXXX (EAPOL key type)
#define WPA2_SIG_OFFSET_1   0xef88
#define WPA2_SIG_OFFSET_2   0xef98
#define WPA2_SIG_MASK       0xFFFF0000  // check opcode + registers, ignore immediate
#define WPA2_SIG_EXPECT_1   0x24050000  // addiu $a1, $zero, ...
#define WPA2_SIG_EXPECT_2   0x24190000  // addiu $t9, $zero, ...

// We're only interested in the WiFi network module (sceNetApctl_Library)
int patchSceNetWpa2(SceModule *mod, int wpa2_mode)
{
    const unsigned char *rsn_data;
    int rsn_len;
    int eapol_key_data_len;
    int header_len;

    // === ANTI-BRICK: Validate module before patching ===

    // Check module pointer and text segment
    if (mod == NULL || mod->text_addr == 0) {
        return -1;
    }

    // Check text segment is large enough for all our patch offsets
    if (mod->text_size < WPA2_PATCH_MIN_TEXT_SIZE) {
        return -1;
    }

    // Verify instruction signatures to confirm correct module version.
    // If the firmware has a different sceNetApctl_Library version,
    // our hardcoded offsets would write to wrong locations.
    u32 sig1 = *(u32 *)(mod->text_addr + WPA2_SIG_OFFSET_1);
    u32 sig2 = *(u32 *)(mod->text_addr + WPA2_SIG_OFFSET_2);
    if ((sig1 & WPA2_SIG_MASK) != WPA2_SIG_EXPECT_1 ||
        (sig2 & WPA2_SIG_MASK) != WPA2_SIG_EXPECT_2) {
        return -1;  // Wrong module version — do not patch
    }

    // Clamp invalid mode to safe default (CCMP)
    if (wpa2_mode < WPA2_MODE_CCMP || wpa2_mode > WPA2_MODE_MIXED) {
        wpa2_mode = WPA2_MODE_CCMP;
    }

    // Select RSN info and lengths based on mode
    switch (wpa2_mode) {
        case WPA2_MODE_TKIP:
            rsn_data = rsn_info_tkip;
            rsn_len = sizeof(rsn_info_tkip);
            eapol_key_data_len = 0x16;  // 22 bytes: RSN tag(1) + len(1) + rsn_info(20)
            header_len = 0x75;          // same base header length
            break;
        case WPA2_MODE_MIXED:
            rsn_data = rsn_info_mixed;
            rsn_len = sizeof(rsn_info_mixed);
            eapol_key_data_len = 0x1A;  // 26 bytes: RSN tag(1) + len(1) + rsn_info(24)
            header_len = 0x79;          // 0x75 + 4 (extra pairwise cipher suite)
            break;
        case WPA2_MODE_CCMP:
        default:
            rsn_data = rsn_info_ccmp;
            rsn_len = sizeof(rsn_info_ccmp);
            eapol_key_data_len = 0x16;  // 22 bytes: RSN tag(1) + len(1) + rsn_info(20)
            header_len = 0x75;
            break;
    }

    // Patch return value (li v0, 4). Then WPA2 will be recognised as WPA!
    _sw(LI_V0(4), mod->text_addr + 0x14dc);

    // Patch header length (mode-dependent)
    _sw(0x24050000 | (header_len & 0xFFFF), mod->text_addr + 0xef88);

    // Set EAPOL key type to 2 (WPA2 handshake)
    _sw(0x24190002, mod->text_addr + 0x0000ef98);

    // Set EAPOL key data length (mode-dependent)
    _sw(0x24080000 | (eapol_key_data_len & 0xFFFF), mod->text_addr + 0xf038);

    // Define RSN tag (48)
    _sw(0x24060030, mod->text_addr + 0xf054);

    // Define RSN tag length (mode-dependent)
    _sw(0x24050000 | (rsn_len & 0xFFFF), mod->text_addr + 0xf058);

    // Clear RSN info region before writing (prevents stale bytes from
    // a larger RSN IE if mode was previously mixed/24 bytes vs ccmp/20 bytes)
    memset((char *)mod->text_addr + 0x11DA8, 0, sizeof(rsn_info_mixed));

    // Fill in RSN information (mode-dependent)
    memcpy((char *)mod->text_addr + 0x11DA8, rsn_data, rsn_len);

    // Ensure RSN info gets copied properly (mode-dependent length)
    _sw(0x24060000 | (rsn_len & 0xFFFF), mod->text_addr + 0xf06c);

    // Replace WPA2 seed
    memcpy((char *)mod->text_addr + 0x11880, wpa2_seed, sizeof(wpa2_seed));

    // Kill stores over our EAPOL 2 key to prevent issues
    _sw(0, mod->text_addr + 0xf07c);
    _sw(0, mod->text_addr + 0xf080);
    _sw(0, mod->text_addr + 0xf0a0);
    _sw(0, mod->text_addr + 0xf18c);
    _sw(0, mod->text_addr + 0xf0b0);
    _sw(0, mod->text_addr + 0xf0bc);
    _sw(0, mod->text_addr + 0xf0c0);
    _sw(0, mod->text_addr + 0xf0c8);
    _sw(0, mod->text_addr + 0xf0cc);
    _sw(0, mod->text_addr + 0xf168);

    // Fix MIC size (should match WPA2 standard)
    _sb(0x79, mod->text_addr + 0xf104);
    _sb(0x75, mod->text_addr + 0xf134);

    // Change EAPOL type to RSN Key (ensures WPA2 handshake)
    _sb(0x02, mod->text_addr + 0xf1e8);
    _sb(0x02, mod->text_addr + 0xf680);
    _sb(0x02, mod->text_addr + 0xf518);
    _sb(0x02, mod->text_addr + 0xf344);
    _sb(0x02, mod->text_addr + 0xe0d0);

    // Set security flag
    _sh(0x308, mod->text_addr + 0xf220);

    // WPA2 doesn't use EAPOL start, so disable it
    _sw(0, mod->text_addr + 0xe9f8);

    // APs using WPA2 won't send a GTK update immediately, so skip waiting for it
    uintptr_t end_msg_4 = mod->text_addr + 0xf464;
    _sw(0x3C050000 | (end_msg_4 >> 16), mod->text_addr + 0xf2e0);
    _sw(0x34A50000 | (end_msg_4 & 0xFFFF), mod->text_addr + 0xf2e4);
    _sw(0x00A00008, mod->text_addr + 0xf2e8);
    _sw(0x02009825, mod->text_addr + 0xf2ec);

    return 0; // Success
}
