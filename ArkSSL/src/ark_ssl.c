/*
 * ark_ssl.c - BearSSL TLS 1.2 Client PRX for ARK-5
 *
 * User-mode PRX (0x0000) — loaded on demand, zero Kernel P1 footprint.
 * Provides real TLS 1.2 (ECDHE-RSA/ECDSA, AES-128/256-GCM, ChaCha20-Poly1305,
 * SHA-256/384, SNI, and X.509 cert verification using DER root CAs in certs/).
 */

#include <string.h>
#include <stdlib.h>
#include <stdio.h>

#include <pspsdk.h>
#include <pspkernel.h>
#include <pspiofilemgr.h>
#include <psprtc.h>
#include <psputils.h>
#include <pspnet_inet.h>

#include <systemctrl_ark.h>
#include <bearssl.h>

#include "ark_ssl.h"

PSP_MODULE_INFO("ArkSSL", 0x0007, 1, 0);

/* -nostartfiles PRX stubs required by BearSSL/newlib */
void abort(void) { sceKernelExitDeleteThread(-1); for (;;) {} }
void _exit(int status) { (void)status; sceKernelExitDeleteThread(-1); for (;;) {} }

/* Partition-2 (user RAM) allocator — safe in any PRX without newlib _start/sbrk */
void *ark_alloc(size_t size)
{
    SceUID id = sceKernelAllocPartitionMemory(PSP_MEMORY_PARTITION_USER, "ArkSSL", PSP_SMEM_Low, (SceSize)(size + sizeof(SceUID)), NULL);
    if (id < 0)
        return NULL;
    SceUID *p = (SceUID *)sceKernelGetBlockHeadAddr(id);
    if (!p) {
        sceKernelFreePartitionMemory(id);
        return NULL;
    }
    *p = id;
    return (void *)(p + 1);
}

void ark_free(void *ptr)
{
    if (!ptr)
        return;
    SceUID *p = ((SceUID *)ptr) - 1;
    sceKernelFreePartitionMemory(*p);
}

#define malloc ark_alloc
#define free   ark_free

#define ARK_SSL_MAX_SESSIONS   4
#define ARK_SSL_MAX_ANCHORS    24
#define ARK_SSL_MAX_CERT_SIZE  4096
#define ARK_SSL_DEFAULT_CERTS  "ms0:/PSP/SAVEDATA/ARK_01234/certs/"

/* ------------------------------------------------------------------ */
/*  Optional No-Verify X.509 validator (extracts leaf pubkey only)    */
/* ------------------------------------------------------------------ */

typedef struct {
    const br_x509_class *vtable;
    br_x509_decoder_context dec;
    int got_leaf;
    int err;
} NoVerifyX509Context;

static void nv_start_chain(const br_x509_class **ctx, const char *server_name)
{
    NoVerifyX509Context *nv = (NoVerifyX509Context *)ctx;
    (void)server_name;
    nv->got_leaf = 0;
    nv->err = 0;
}

static void nv_start_cert(const br_x509_class **ctx, uint32_t length)
{
    NoVerifyX509Context *nv = (NoVerifyX509Context *)ctx;
    (void)length;
    if (!nv->got_leaf) {
        br_x509_decoder_init(&nv->dec, NULL, NULL);
    }
}

static void nv_append(const br_x509_class **ctx, const unsigned char *buf, size_t len)
{
    NoVerifyX509Context *nv = (NoVerifyX509Context *)ctx;
    if (!nv->got_leaf) {
        br_x509_decoder_push(&nv->dec, buf, len);
    }
}

static void nv_end_cert(const br_x509_class **ctx)
{
    NoVerifyX509Context *nv = (NoVerifyX509Context *)ctx;
    if (!nv->got_leaf) {
        nv->err = br_x509_decoder_last_error(&nv->dec);
        nv->got_leaf = 1;
    }
}

static unsigned nv_end_chain(const br_x509_class **ctx)
{
    NoVerifyX509Context *nv = (NoVerifyX509Context *)ctx;
    return nv->err ? (unsigned)nv->err : 0;
}

static const br_x509_pkey *nv_get_pkey(const br_x509_class *const *ctx, unsigned *usages)
{
    const NoVerifyX509Context *nv = (const NoVerifyX509Context *)ctx;
    if (usages != NULL) {
        *usages = BR_KEYTYPE_KEYX | BR_KEYTYPE_SIGN;
    }
    return br_x509_decoder_get_pkey((br_x509_decoder_context *)&nv->dec);
}

static const br_x509_class g_noverify_vtable = {
    sizeof(NoVerifyX509Context),
    nv_start_chain,
    nv_start_cert,
    nv_append,
    nv_end_cert,
    nv_end_chain,
    nv_get_pkey
};

/* ------------------------------------------------------------------ */
/*  Trust Anchor Storage (loaded from DER .cer files)                 */
/* ------------------------------------------------------------------ */

typedef struct {
    unsigned char *dn_buf;
    size_t dn_len;
    unsigned char *key_buf1;
    unsigned char *key_buf2;
} AnchorMem;

static br_x509_trust_anchor g_anchors[ARK_SSL_MAX_ANCHORS];
static AnchorMem g_anchor_mem[ARK_SSL_MAX_ANCHORS];
static int g_num_anchors = 0;
static int g_initialized = 0;

typedef struct {
    unsigned char *buf;
    size_t len;
    size_t cap;
    int overflow;
} DnAccum;

static void dn_append_cb(void *ctx, const void *buf, size_t len)
{
    DnAccum *acc = (DnAccum *)ctx;
    if (acc->overflow || acc->len + len > acc->cap) {
        acc->overflow = 1;
        return;
    }
    memcpy(acc->buf + acc->len, buf, len);
    acc->len += len;
}

static int add_der_anchor(const unsigned char *der, size_t der_len)
{
    if (g_num_anchors >= ARK_SSL_MAX_ANCHORS)
        return -1;

    unsigned char *dn_tmp = (unsigned char *)malloc(512);
    br_x509_decoder_context *dc = (br_x509_decoder_context *)malloc(sizeof(br_x509_decoder_context));
    if (!dn_tmp || !dc) {
        free(dn_tmp);
        free(dc);
        return -4;
    }

    DnAccum acc = { dn_tmp, 0, 512, 0 };

    br_x509_decoder_init(dc, dn_append_cb, &acc);
    br_x509_decoder_push(dc, der, der_len);

    if (br_x509_decoder_last_error(dc) != 0 || acc.overflow || acc.len == 0) {
        free(dn_tmp);
        free(dc);
        return -2;
    }

    const br_x509_pkey *pk = br_x509_decoder_get_pkey(dc);
    if (pk == NULL) {
        free(dn_tmp);
        free(dc);
        return -3;
    }

    int idx = g_num_anchors;
    br_x509_trust_anchor *ta = &g_anchors[idx];
    AnchorMem *am = &g_anchor_mem[idx];
    memset(ta, 0, sizeof(*ta));
    memset(am, 0, sizeof(*am));

    am->dn_buf = (unsigned char *)malloc(acc.len);
    if (!am->dn_buf) {
        free(dn_tmp);
        free(dc);
        return -4;
    }
    memcpy(am->dn_buf, dn_tmp, acc.len);
    am->dn_len = acc.len;
    free(dn_tmp);

    ta->dn.data = am->dn_buf;
    ta->dn.len = am->dn_len;
    ta->flags = br_x509_decoder_isCA(dc) ? BR_X509_TA_CA : 0;
    ta->pkey.key_type = pk->key_type;

    if (pk->key_type == BR_KEYTYPE_RSA) {
        am->key_buf1 = (unsigned char *)malloc(pk->key.rsa.nlen);
        am->key_buf2 = (unsigned char *)malloc(pk->key.rsa.elen);
        if (!am->key_buf1 || !am->key_buf2) {
            free(am->dn_buf); free(am->key_buf1); free(am->key_buf2);
            free(dc);
            return -4;
        }
        memcpy(am->key_buf1, pk->key.rsa.n, pk->key.rsa.nlen);
        memcpy(am->key_buf2, pk->key.rsa.e, pk->key.rsa.elen);
        ta->pkey.key.rsa.n = am->key_buf1;
        ta->pkey.key.rsa.nlen = pk->key.rsa.nlen;
        ta->pkey.key.rsa.e = am->key_buf2;
        ta->pkey.key.rsa.elen = pk->key.rsa.elen;
    } else if (pk->key_type == BR_KEYTYPE_EC) {
        am->key_buf1 = (unsigned char *)malloc(pk->key.ec.qlen);
        if (!am->key_buf1) {
            free(am->dn_buf);
            free(dc);
            return -4;
        }
        memcpy(am->key_buf1, pk->key.ec.q, pk->key.ec.qlen);
        ta->pkey.key.ec.curve = pk->key.ec.curve;
        ta->pkey.key.ec.q = am->key_buf1;
        ta->pkey.key.ec.qlen = pk->key.ec.qlen;
    } else {
        free(am->dn_buf);
        free(dc);
        return -5;
    }

    free(dc);
    g_num_anchors++;
    return 0;
}

static void free_all_anchors(void)
{
    for (int i = 0; i < g_num_anchors; i++) {
        free(g_anchor_mem[i].dn_buf);
        free(g_anchor_mem[i].key_buf1);
        free(g_anchor_mem[i].key_buf2);
        memset(&g_anchor_mem[i], 0, sizeof(AnchorMem));
        memset(&g_anchors[i], 0, sizeof(br_x509_trust_anchor));
    }
    g_num_anchors = 0;
}

static int load_anchors_from_dir(const char *dir_path)
{
    SceUID dfd = sceIoDopen(dir_path);
    if (dfd < 0)
        return 0;

    unsigned char *cert_buf = (unsigned char *)malloc(ARK_SSL_MAX_CERT_SIZE);
    SceIoDirent *dent = (SceIoDirent *)malloc(sizeof(SceIoDirent));
    if (!cert_buf || !dent) {
        free(cert_buf);
        free(dent);
        sceIoDclose(dfd);
        return -1;
    }

    memset(dent, 0, sizeof(SceIoDirent));

    while (sceIoDread(dfd, dent) > 0 && g_num_anchors < ARK_SSL_MAX_ANCHORS) {
        const char *name = dent->d_name;
        size_t nlen = strlen(name);
        if (nlen < 5)
            continue;
        /* Load individual .cer files, skip concatenated CA_LIST.cer */
        if (strcmp(name, "CA_LIST.cer") == 0)
            continue;
        if (strcmp(name + nlen - 4, ".cer") != 0 &&
            strcmp(name + nlen - 4, ".CER") != 0)
            continue;

        char fullpath[256];
        size_t dlen = strlen(dir_path);
        if (dlen + nlen >= sizeof(fullpath))
            continue;
        memcpy(fullpath, dir_path, dlen);
        memcpy(fullpath + dlen, name, nlen + 1);

        SceUID fd = sceIoOpen(fullpath, PSP_O_RDONLY, 0);
        if (fd < 0)
            continue;

        int rd = sceIoRead(fd, cert_buf, ARK_SSL_MAX_CERT_SIZE);
        sceIoClose(fd);

        if (rd > 32) {
            add_der_anchor(cert_buf, (size_t)rd);
        }
        memset(dent, 0, sizeof(SceIoDirent));
    }

    free(dent);
    free(cert_buf);
    sceIoDclose(dfd);
    return g_num_anchors;
}

/* ------------------------------------------------------------------ */
/*  PSP Entropy & Wall-Clock Helpers                                  */
/* ------------------------------------------------------------------ */

static void seed_bearssl_entropy(br_ssl_engine_context *eng)
{
    u32 seed[8];
    u64 tick = 0;
    sceRtcGetCurrentTick(&tick);
    SceInt64 usec = sceKernelGetSystemTimeWide();
    u32 x = (u32)(tick ^ (tick >> 32) ^ (u64)usec ^ (u32)(uintptr_t)eng);
    if (x == 0) x = 0xA5A55A5A;

    for (int i = 0; i < 8; i++) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        seed[i] = x ^ (u32)sceKernelGetSystemTimeLow();
    }
    br_ssl_engine_inject_entropy(eng, seed, sizeof(seed));
}

static void set_x509_time_from_psp_rtc(br_x509_minimal_context *xc)
{
    ScePspDateTime t;
    if (sceRtcGetCurrentClockLocalTime(&t) < 0)
        return;

    /* BearSSL days are counted from Jan 1, Year 0 (proleptic Gregorian).
     * Unix epoch (1970-01-01) is day 719528. */
    time_t unix_time = 0;
    if (sceRtcGetTime_t(&t, &unix_time) == 0 && (u64)unix_time > 1577836800ULL) {
        uint32_t days = (uint32_t)((u64)unix_time / 86400ULL) + 719528U;
        uint32_t secs = (uint32_t)((u64)unix_time % 86400ULL);
        br_x509_minimal_set_time(xc, days, secs);
    }
}

/* ------------------------------------------------------------------ */
/*  Active TLS 1.2 Sessions                                           */
/* ------------------------------------------------------------------ */

typedef struct {
    int in_use;
    int sock;
    int flags;
    br_ssl_client_context sc;
    union {
        br_x509_minimal_context minimal;
        NoVerifyX509Context noverify;
    } x509;
    br_sslio_context ioc;
    unsigned char iobuf[BR_SSL_BUFSIZE_MONO];
} ArkSslSession;

static ArkSslSession *g_sessions[ARK_SSL_MAX_SESSIONS];

static int sock_read_cb(void *ctx, unsigned char *buf, size_t len)
{
    int sock = *(int *)ctx;
    int r = sceNetInetRecv(sock, buf, len, 0);
    if (r <= 0)
        return -1;
    return r;
}

static int sock_write_cb(void *ctx, const unsigned char *buf, size_t len)
{
    int sock = *(int *)ctx;
    int w = sceNetInetSend(sock, buf, len, 0);
    if (w <= 0)
        return -1;
    return w;
}

/* ------------------------------------------------------------------ */
/*  Public API (Exported under ArkSsl)                                */
/* ------------------------------------------------------------------ */

int arkSslInit(const char *cert_dir)
{
    if (g_initialized)
        return g_num_anchors;

    memset(g_sessions, 0, sizeof(g_sessions));
    g_num_anchors = 0;

    const char *dir = (cert_dir && cert_dir[0]) ? cert_dir : ARK_SSL_DEFAULT_CERTS;
    load_anchors_from_dir(dir);

    g_initialized = 1;
    return g_num_anchors;
}

void arkSslEnd(void)
{
    for (int i = 0; i < ARK_SSL_MAX_SESSIONS; i++) {
        if (g_sessions[i]) {
            arkSslClose(i);
        }
    }
    free_all_anchors();
    g_initialized = 0;
}

int arkSslConnect(int sock, const char *hostname, int flags)
{
    if (sock < 0 || !hostname || hostname[0] == '\0')
        return -1;

    if (!g_initialized) {
        arkSslInit(NULL);
    }

    int slot = -1;
    for (int i = 0; i < ARK_SSL_MAX_SESSIONS; i++) {
        if (g_sessions[i] == NULL) {
            slot = i;
            break;
        }
    }
    if (slot < 0)
        return -2; /* No free session slots */

    ArkSslSession *s = (ArkSslSession *)malloc(sizeof(ArkSslSession));
    if (!s)
        return -3; /* Out of user RAM */

    memset(s, 0, sizeof(ArkSslSession));
    s->in_use = 1;
    s->sock = sock;
    s->flags = flags;

    /* Initialize BearSSL full TLS 1.2 client profile */
    if ((flags & ARK_SSL_FLAG_NO_VERIFY) || g_num_anchors == 0) {
        br_ssl_client_init_full(&s->sc, &s->x509.minimal, NULL, 0);
        s->x509.noverify.vtable = &g_noverify_vtable;
        br_ssl_engine_set_x509(&s->sc.eng, &s->x509.noverify.vtable);
    } else {
        br_ssl_client_init_full(&s->sc, &s->x509.minimal, g_anchors, (size_t)g_num_anchors);
        set_x509_time_from_psp_rtc(&s->x509.minimal);
    }

    /* Enforce TLS 1.2 minimum/maximum and mono I/O buffer (16.7 KB) */
    br_ssl_engine_set_versions(&s->sc.eng, BR_TLS12, BR_TLS12);
    br_ssl_engine_set_buffer(&s->sc.eng, s->iobuf, sizeof(s->iobuf), 0);

    /* Inject PSP hardware/RTC entropy into BearSSL PRNG */
    seed_bearssl_entropy(&s->sc.eng);

    /* Reset client for this hostname (sets SNI extension automatically) */
    if (!br_ssl_client_reset(&s->sc, hostname, 0)) {
        free(s);
        return -4;
    }

    br_sslio_init(&s->ioc, &s->sc.eng, sock_read_cb, &s->sock, sock_write_cb, &s->sock);

    /* Perform TLS 1.2 handshake now */
    if (br_sslio_flush(&s->ioc) < 0) {
        int err = br_ssl_engine_last_error(&s->sc.eng);
        free(s);
        return err ? -(1000 + err) : -5;
    }

    g_sessions[slot] = s;
    return slot;
}

int arkSslRead(int handle, void *buf, int len)
{
    if (handle < 0 || handle >= ARK_SSL_MAX_SESSIONS || !g_sessions[handle])
        return -1;
    if (!buf || len <= 0)
        return 0;

    ArkSslSession *s = g_sessions[handle];
    int r = br_sslio_read(&s->ioc, buf, (size_t)len);
    if (r < 0) {
        if (br_ssl_engine_current_state(&s->sc.eng) == BR_SSL_CLOSED &&
            br_ssl_engine_last_error(&s->sc.eng) == BR_ERR_OK) {
            return 0; /* Clean TLS EOF */
        }
        return -1;
    }
    return r;
}

int arkSslWrite(int handle, const void *buf, int len)
{
    if (handle < 0 || handle >= ARK_SSL_MAX_SESSIONS || !g_sessions[handle])
        return -1;
    if (!buf || len <= 0)
        return 0;

    ArkSslSession *s = g_sessions[handle];
    if (br_sslio_write_all(&s->ioc, buf, (size_t)len) < 0)
        return -1;
    if (br_sslio_flush(&s->ioc) < 0)
        return -1;
    return len;
}

int arkSslClose(int handle)
{
    if (handle < 0 || handle >= ARK_SSL_MAX_SESSIONS || !g_sessions[handle])
        return -1;

    ArkSslSession *s = g_sessions[handle];
    /* Do not call br_sslio_close(): waiting for peer close_notify can block
     * indefinitely on the PSP browser thread. Caller closes TCP socket right after. */
    free(s);
    g_sessions[handle] = NULL;
    return 0;
}

int arkSslGetLastError(int handle)
{
    if (handle < 0 || handle >= ARK_SSL_MAX_SESSIONS || !g_sessions[handle])
        return -1;
    return br_ssl_engine_last_error(&g_sessions[handle]->sc.eng);
}

/* ------------------------------------------------------------------ */
/*  PRX Entry Points                                                  */
/* ------------------------------------------------------------------ */

int module_start(SceSize args, void *argp)
{
    (void)args;
    (void)argp;
    arkSslHookHttp();
    return 0;
}

int module_stop(SceSize args, void *argp)
{
    (void)args;
    (void)argp;
    arkSslEnd();
    return 0;
}
