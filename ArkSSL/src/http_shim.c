/*
 * http_shim.c - Transparent sceHttp -> BearSSL TLS 1.2 HTTPS shim
 *
 * Runs inside user-mode ark_ssl.prx (same address space as sceHTTP_Library).
 * Intercepts https:// connections created through Sony's sceHttp API and
 * serves them over BearSSL TLS 1.2 + HTTP/1.1 on sceNetInet sockets.
 * Plain http:// connections pass straight through to Sony's sceHTTP_Library.
 */

#include <string.h>
#include <pspsdk.h>
#include <pspkernel.h>
#include <pspnet_inet.h>
#include <pspnet_resolver.h>
#include <psphttp.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <cfwmacros.h>
#include <systemctrl.h>
#include <bearssl.h>

#include "ark_ssl.h"

/* External user-partition allocator from ark_ssl.c */
extern void *ark_alloc(size_t size);
extern void  ark_free(void *ptr);

/* Exact sceHttp NIDs from PSP SDK libpsphttp.a */
#define NID_sceHttpCreateConnection             0x8EEFD953
#define NID_sceHttpCreateConnectionWithURL      0xCDF8ECB9
#define NID_sceHttpDeleteConnection             0x5152773B
#define NID_sceHttpCreateRequest                0x47347B50
#define NID_sceHttpCreateRequestWithURL         0xB509B09E
#define NID_sceHttpDeleteRequest                0xA5512E01
#define NID_sceHttpAddExtraHeader               0x3EABA285
#define NID_sceHttpSendRequest                  0xBB70706F
#define NID_sceHttpSendRequestInCacheFirstMode  0x9AFC98B2
#define NID_sceHttpGetStatusCode                0x4CC7D78F
#define NID_sceHttpGetContentLength             0x0282A3BD
#define NID_sceHttpGetAllHeader                 0xDB266CCF
#define NID_sceHttpReadData                     0xEDEEB999
#define NID_sceHttpAbortRequest                 0xC10B6BD9

/* Distinct positive virtual handle prefixes (never collide with Sony IDs) */
#define VCONN_MAGIC     0x41520000
#define VREQ_MAGIC      0x41530000
#define VHANDLE_MASK    0xFFFF0000
#define VSLOT_MASK      0x0000FFFF

#define MAX_VCONNS      6
#define MAX_VREQS       6
#define MAX_HOST_LEN    256
#define MAX_PATH_LEN    512
#define MAX_EXTRA_HDR   1024
#define MAX_RESP_HDR    4096

typedef struct {
    int in_use;
    int templateid;
    char host[MAX_HOST_LEN];
    u16 port;
    char extra_hdrs[MAX_EXTRA_HDR];
    int extra_hdrs_len;
} VHttpsConn;

typedef struct {
    int in_use;
    int conn_slot;
    int method;
    char path[MAX_PATH_LEN];
    u64 req_content_len;
    char extra_hdrs[MAX_EXTRA_HDR];
    int extra_hdrs_len;

    /* Live transport state */
    int sock;
    int ssl_handle;
    int sent;

    /* Parsed response state */
    int status_code;
    int has_content_length;
    u64 content_length;
    u64 body_read;
    int chunked;
    int chunk_rem;
    int chunk_eof;

    /* Response header storage + leftover body bytes read with headers */
    char *resp_hdrs;
    int resp_hdrs_len;
    u8 *leftover;
    int leftover_len;
    int leftover_pos;
} VHttpsReq;

static VHttpsConn *g_conns[MAX_VCONNS];
static VHttpsReq  *g_reqs[MAX_VREQS];
static int g_http_hooked = 0;

/* Original Sony sceHttp function pointers (populated by HIJACK_FUNCTION) */
static int (*orig_CreateConnection)(int, char *, char *, unsigned short, int) = NULL;
static int (*orig_CreateConnectionWithURL)(int, const char *, int) = NULL;
static int (*orig_DeleteConnection)(int) = NULL;
static int (*orig_CreateRequest)(int, PspHttpMethod, char *, SceULong64) = NULL;
static int (*orig_CreateRequestWithURL)(int, PspHttpMethod, char *, SceULong64) = NULL;
static int (*orig_DeleteRequest)(int) = NULL;
static int (*orig_AddExtraHeader)(int, char *, char *, int) = NULL;
static int (*orig_SendRequest)(int, void *, unsigned int) = NULL;
static int (*orig_SendRequestCache)(int, void *, unsigned int) = NULL;
static int (*orig_GetStatusCode)(int, int *) = NULL;
static int (*orig_GetContentLength)(int, SceULong64 *) = NULL;
static int (*orig_GetAllHeader)(int, unsigned char **, unsigned int *) = NULL;
static int (*orig_ReadData)(int, void *, unsigned int) = NULL;
static int (*orig_AbortRequest)(int) = NULL;

/* ------------------------------------------------------------------ */
/*  Small freestanding string/number helpers (zero newlib dependency) */
/* ------------------------------------------------------------------ */

static int ascii_tolower(int c)
{
    return (c >= 'A' && c <= 'Z') ? (c + 32) : c;
}

static int ci_strncmp(const char *a, const char *b, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        int ca = ascii_tolower((unsigned char)a[i]);
        int cb = ascii_tolower((unsigned char)b[i]);
        if (ca != cb) return ca - cb;
        if (ca == 0) return 0;
    }
    return 0;
}

static u64 parse_u64_dec(const char *s)
{
    u64 v = 0;
    while (*s == ' ' || *s == '\t') s++;
    while (*s >= '0' && *s <= '9') {
        v = v * 10 + (u64)(*s - '0');
        s++;
    }
    return v;
}

static int parse_hex_int(const char *s)
{
    int v = 0;
    while (*s == ' ' || *s == '\t') s++;
    while (1) {
        char c = *s;
        if (c >= '0' && c <= '9') v = (v << 4) | (c - '0');
        else if (c >= 'a' && c <= 'f') v = (v << 4) | (c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') v = (v << 4) | (c - 'A' + 10);
        else break;
        s++;
    }
    return v;
}

static int format_u64_dec(u64 val, char *out)
{
    char tmp[24];
    int n = 0;
    if (val == 0) {
        out[0] = '0';
        out[1] = '\0';
        return 1;
    }
    while (val > 0 && n < 22) {
        tmp[n++] = (char)('0' + (val % 10));
        val /= 10;
    }
    for (int i = 0; i < n; i++) {
        out[i] = tmp[n - 1 - i];
    }
    out[n] = '\0';
    return n;
}

static void buf_append(char *dst, int *len, int cap, const char *src, int slen)
{
    if (*len + slen >= cap)
        slen = cap - 1 - *len;
    if (slen <= 0)
        return;
    memcpy(dst + *len, src, (size_t)slen);
    *len += slen;
    dst[*len] = '\0';
}

static void buf_append_str(char *dst, int *len, int cap, const char *s)
{
    buf_append(dst, len, cap, s, (int)strlen(s));
}

/* Parse IPv4 dotted-quad into network byte order; returns 1 on success */
static int parse_ipv4(const char *s, u32 *out_ip)
{
    u8 oct[4];
    int idx = 0;
    while (*s && idx < 4) {
        if (*s < '0' || *s > '9') return 0;
        unsigned int val = 0;
        while (*s >= '0' && *s <= '9') {
            val = val * 10 + (unsigned int)(*s - '0');
            if (val > 255) return 0;
            s++;
        }
        oct[idx++] = (u8)val;
        if (idx < 4) {
            if (*s != '.') return 0;
            s++;
        }
    }
    if (idx != 4 || *s != '\0') return 0;
    *out_ip = ((u32)oct[0]) | ((u32)oct[1] << 8) | ((u32)oct[2] << 16) | ((u32)oct[3] << 24);
    return 1;
}

/* Parse https://host[:port][/path] */
static int parse_https_url(const char *url, char *host_out, int host_cap, u16 *port_out, char *path_out, int path_cap)
{
    if (!url || ci_strncmp(url, "https://", 8) != 0)
        return 0;

    const char *p = url + 8;
    const char *slash = strchr(p, '/');
    const char *host_end = slash ? slash : (p + strlen(p));
    const char *colon = NULL;

    for (const char *q = p; q < host_end; q++) {
        if (*q == ':') {
            colon = q;
            break;
        }
    }

    int hlen = (int)((colon ? colon : host_end) - p);
    if (hlen <= 0 || hlen >= host_cap)
        return 0;
    memcpy(host_out, p, (size_t)hlen);
    host_out[hlen] = '\0';

    if (port_out) {
        if (colon && colon + 1 < host_end) {
            u64 pt = parse_u64_dec(colon + 1);
            *port_out = (pt > 0 && pt <= 65535) ? (u16)pt : 443;
        } else {
            *port_out = 443;
        }
    }

    if (path_out && path_cap > 1) {
        if (slash) {
            int plen = (int)strlen(slash);
            if (plen >= path_cap) plen = path_cap - 1;
            memcpy(path_out, slash, (size_t)plen);
            path_out[plen] = '\0';
        } else {
            path_out[0] = '/';
            path_out[1] = '\0';
        }
    }
    return 1;
}

static inline int is_vconn(int id)
{
    if ((id & VHANDLE_MASK) != VCONN_MAGIC) return 0;
    int slot = id & VSLOT_MASK;
    return (slot >= 0 && slot < MAX_VCONNS && g_conns[slot] != NULL);
}

static inline int is_vreq(int id)
{
    if ((id & VHANDLE_MASK) != VREQ_MAGIC) return 0;
    int slot = id & VSLOT_MASK;
    return (slot >= 0 && slot < MAX_VREQS && g_reqs[slot] != NULL);
}

static void close_req_transport(VHttpsReq *r)
{
    if (r->ssl_handle >= 0) {
        arkSslClose(r->ssl_handle);
        r->ssl_handle = -1;
    }
    if (r->sock >= 0) {
        sceNetInetClose(r->sock);
        r->sock = -1;
    }
}

/* Raw read from leftover buffer or BearSSL */
static int req_raw_read(VHttpsReq *r, void *buf, int len)
{
    if (r->leftover && r->leftover_pos < r->leftover_len) {
        int avail = r->leftover_len - r->leftover_pos;
        int n = (len < avail) ? len : avail;
        memcpy(buf, r->leftover + r->leftover_pos, (size_t)n);
        r->leftover_pos += n;
        if (r->leftover_pos >= r->leftover_len) {
            ark_free(r->leftover);
            r->leftover = NULL;
            r->leftover_len = 0;
            r->leftover_pos = 0;
        }
        return n;
    }
    if (r->ssl_handle < 0)
        return 0;
    return arkSslRead(r->ssl_handle, buf, len);
}

/* Read one CRLF-terminated line (for chunked transfer-encoding) */
static int req_read_line(VHttpsReq *r, char *line, int cap)
{
    int pos = 0;
    while (pos < cap - 1) {
        char c;
        int n = req_raw_read(r, &c, 1);
        if (n <= 0) break;
        line[pos++] = c;
        if (c == '\n') break;
    }
    line[pos] = '\0';
    return pos;
}

/* ------------------------------------------------------------------ */
/*  Hooked sceHttp Functions                                          */
/* ------------------------------------------------------------------ */

static int alloc_vconn(int templateid, const char *host, u16 port)
{
    for (int i = 0; i < MAX_VCONNS; i++) {
        if (g_conns[i] == NULL) {
            VHttpsConn *c = (VHttpsConn *)ark_alloc(sizeof(VHttpsConn));
            if (!c) return -1;
            memset(c, 0, sizeof(*c));
            c->in_use = 1;
            c->templateid = templateid;
            size_t hlen = strlen(host);
            if (hlen >= MAX_HOST_LEN) hlen = MAX_HOST_LEN - 1;
            memcpy(c->host, host, hlen);
            c->host[hlen] = '\0';
            c->port = port ? port : 443;
            g_conns[i] = c;
            return VCONN_MAGIC | i;
        }
    }
    return -1;
}

static void ark_ssl_log_line(const char *host, const char *stage, int val);
static int g_conn_log_count = 0;

static int hook_CreateConnection(int templateid, char *host, char *scheme, unsigned short port, int unknown)
{
    if (g_conn_log_count < 5) {
        g_conn_log_count++;
        ark_ssl_log_line(host ? host : "null", "cc_port", (int)port);
    }
    int is_https = (port == 443) || (scheme && ci_strncmp(scheme, "https", 5) == 0);
    if (is_https && host && host[0]) {
        int id = alloc_vconn(templateid, host, port ? port : 443);
        if (id > 0) return id;
    }
    return orig_CreateConnection ? orig_CreateConnection(templateid, host, scheme, port, unknown) : -1;
}

static int hook_CreateConnectionWithURL(int templateid, const char *url, int unknown)
{
    if (g_conn_log_count < 5) {
        g_conn_log_count++;
        ark_ssl_log_line(url ? url : "null", "cc_url", 1);
    }
    char host[MAX_HOST_LEN];
    u16 port = 443;
    if (parse_https_url(url, host, sizeof(host), &port, NULL, 0)) {
        int id = alloc_vconn(templateid, host, port);
        if (id > 0) return id;
    }
    return orig_CreateConnectionWithURL ? orig_CreateConnectionWithURL(templateid, url, unknown) : -1;
}

static int hook_DeleteConnection(int connid)
{
    if (is_vconn(connid)) {
        int slot = connid & VSLOT_MASK;
        ark_free(g_conns[slot]);
        g_conns[slot] = NULL;
        return 0;
    }
    return orig_DeleteConnection ? orig_DeleteConnection(connid) : -1;
}

static int alloc_vreq(int connid, PspHttpMethod method, const char *path, SceULong64 contentlen)
{
    int cslot = connid & VSLOT_MASK;
    for (int i = 0; i < MAX_VREQS; i++) {
        if (g_reqs[i] == NULL) {
            VHttpsReq *r = (VHttpsReq *)ark_alloc(sizeof(VHttpsReq));
            if (!r) return -1;
            memset(r, 0, sizeof(*r));
            r->in_use = 1;
            r->conn_slot = cslot;
            r->method = (int)method;
            r->req_content_len = (u64)contentlen;
            r->sock = -1;
            r->ssl_handle = -1;
            if (path && path[0]) {
                size_t plen = strlen(path);
                if (plen >= MAX_PATH_LEN) plen = MAX_PATH_LEN - 1;
                memcpy(r->path, path, plen);
                r->path[plen] = '\0';
            } else {
                r->path[0] = '/';
                r->path[1] = '\0';
            }
            g_reqs[i] = r;
            return VREQ_MAGIC | i;
        }
    }
    return -1;
}

static int hook_CreateRequest(int connid, PspHttpMethod method, char *path, SceULong64 contentlength)
{
    if (is_vconn(connid)) {
        return alloc_vreq(connid, method, path, contentlength);
    }
    return orig_CreateRequest ? orig_CreateRequest(connid, method, path, contentlength) : -1;
}

static int hook_CreateRequestWithURL(int connid, PspHttpMethod method, char *url, SceULong64 contentlength)
{
    if (is_vconn(connid)) {
        char host[MAX_HOST_LEN];
        char path[MAX_PATH_LEN];
        if (parse_https_url(url, host, sizeof(host), NULL, path, sizeof(path))) {
            return alloc_vreq(connid, method, path, contentlength);
        }
        return alloc_vreq(connid, method, url, contentlength);
    }
    return orig_CreateRequestWithURL ? orig_CreateRequestWithURL(connid, method, url, contentlength) : -1;
}

static int hook_DeleteRequest(int reqid)
{
    if (is_vreq(reqid)) {
        int slot = reqid & VSLOT_MASK;
        VHttpsReq *r = g_reqs[slot];
        close_req_transport(r);
        if (r->resp_hdrs) ark_free(r->resp_hdrs);
        if (r->leftover) ark_free(r->leftover);
        ark_free(r);
        g_reqs[slot] = NULL;
        return 0;
    }
    return orig_DeleteRequest ? orig_DeleteRequest(reqid) : -1;
}

static int hook_AddExtraHeader(int id, char *name, char *value, int mode)
{
    if (is_vconn(id)) {
        VHttpsConn *c = g_conns[id & VSLOT_MASK];
        if (name && value && ci_strncmp(name, "Accept-Encoding", 15) != 0) {
            buf_append_str(c->extra_hdrs, &c->extra_hdrs_len, MAX_EXTRA_HDR, name);
            buf_append_str(c->extra_hdrs, &c->extra_hdrs_len, MAX_EXTRA_HDR, ": ");
            buf_append_str(c->extra_hdrs, &c->extra_hdrs_len, MAX_EXTRA_HDR, value);
            buf_append_str(c->extra_hdrs, &c->extra_hdrs_len, MAX_EXTRA_HDR, "\r\n");
        }
        return 0;
    }
    if (is_vreq(id)) {
        VHttpsReq *r = g_reqs[id & VSLOT_MASK];
        if (name && value && ci_strncmp(name, "Accept-Encoding", 15) != 0) {
            buf_append_str(r->extra_hdrs, &r->extra_hdrs_len, MAX_EXTRA_HDR, name);
            buf_append_str(r->extra_hdrs, &r->extra_hdrs_len, MAX_EXTRA_HDR, ": ");
            buf_append_str(r->extra_hdrs, &r->extra_hdrs_len, MAX_EXTRA_HDR, value);
            buf_append_str(r->extra_hdrs, &r->extra_hdrs_len, MAX_EXTRA_HDR, "\r\n");
        }
        return 0;
    }
    return orig_AddExtraHeader ? orig_AddExtraHeader(id, name, value, mode) : -1;
}

static void ark_ssl_log_line(const char *host, const char *stage, int val)
{
    char line[192];
    int len = 0;
    char ms_buf[24];
    format_u64_dec((u64)(sceKernelGetSystemTimeLow() / 1000), ms_buf);
    buf_append_str(line, &len, sizeof(line), "[");
    buf_append_str(line, &len, sizeof(line), ms_buf);
    buf_append_str(line, &len, sizeof(line), "] [ArkSSL] ");
    buf_append_str(line, &len, sizeof(line), host ? host : "?");
    buf_append_str(line, &len, sizeof(line), " ");
    buf_append_str(line, &len, sizeof(line), stage);
    buf_append_str(line, &len, sizeof(line), "=");
    if (val < 0) {
        buf_append_str(line, &len, sizeof(line), "-");
        char num[24];
        format_u64_dec((u64)(-(s64)val), num);
        buf_append_str(line, &len, sizeof(line), num);
    } else {
        char num[24];
        format_u64_dec((u64)val, num);
        buf_append_str(line, &len, sizeof(line), num);
    }
    buf_append_str(line, &len, sizeof(line), "\n");

    SceUID fd = sceIoOpen("ms0:/ark5.log", PSP_O_WRONLY | PSP_O_CREAT | PSP_O_APPEND, 0777);
    if (fd >= 0) {
        sceIoWrite(fd, line, len);
        sceIoClose(fd);
    }
}

static int resolve_hostname(const char *host, u32 *out_ip)
{
    if (parse_ipv4(host, out_ip))
        return 0;

    void *rbuf = ark_alloc(1024);
    if (!rbuf) return -1;

    int rid = -1;
    int res = sceNetResolverCreate(&rid, rbuf, 1024);
    if (res < 0) {
        sceNetResolverInit();
        res = sceNetResolverCreate(&rid, rbuf, 1024);
        if (res < 0) {
            ark_free(rbuf);
            return res;
        }
    }

    struct in_addr addr;
    memset(&addr, 0, sizeof(addr));
    res = sceNetResolverStartNtoA(rid, host, &addr, 5, 3);
    sceNetResolverDelete(rid);
    ark_free(rbuf);

    if (res < 0)
        return res;

    *out_ip = addr.s_addr;
    return 0;
}

static void parse_response_headers(VHttpsReq *r)
{
    if (!r->resp_hdrs || r->resp_hdrs_len <= 0)
        return;

    /* Status line: HTTP/1.x NNN ... */
    const char *p = r->resp_hdrs;
    const char *sp = strchr(p, ' ');
    if (sp) {
        r->status_code = (int)parse_u64_dec(sp + 1);
    }

    /* Walk header lines */
    while (*p) {
        const char *eol = strstr(p, "\r\n");
        if (!eol) break;
        if (eol == p) break;

        if (ci_strncmp(p, "Content-Length:", 15) == 0) {
            r->content_length = parse_u64_dec(p + 15);
            r->has_content_length = 1;
        } else if (ci_strncmp(p, "Transfer-Encoding:", 18) == 0) {
            const char *v = p + 18;
            while (v < eol && (*v == ' ' || *v == '\t')) v++;
            if (ci_strncmp(v, "chunked", 7) == 0) {
                r->chunked = 1;
            }
        }
        p = eol + 2;
    }
}

static int do_https_send(int reqid, void *data, unsigned int datasize)
{
    VHttpsReq *r = g_reqs[reqid & VSLOT_MASK];
    VHttpsConn *c = (r->conn_slot >= 0 && r->conn_slot < MAX_VCONNS) ? g_conns[r->conn_slot] : NULL;
    if (!c) return -1;

    close_req_transport(r);

    /* 1. DNS resolve */
    u32 ip = 0;
    int dns_res = resolve_hostname(c->host, &ip);
    if (dns_res < 0) {
        ark_ssl_log_line(c->host, "dns_err", dns_res);
        return -1;
    }

    /* 2. TCP connect (PSP BSD sockaddr_in requires sin_len!) */
    int sock = sceNetInetSocket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) {
        ark_ssl_log_line(c->host, "sock_err", sock);
        return -2;
    }

    u32 tv[2] = { 10, 0 }; /* 10s recv/send timeout so browser never hangs */
    sceNetInetSetsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, tv, sizeof(tv));
    sceNetInetSetsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, tv, sizeof(tv));

    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_len = sizeof(sin);
    sin.sin_family = AF_INET;
    sin.sin_port = (u16)((c->port >> 8) | (c->port << 8));
    sin.sin_addr.s_addr = ip;

    int cres = sceNetInetConnect(sock, (struct sockaddr *)&sin, sizeof(sin));
    if (cres < 0) {
        ark_ssl_log_line(c->host, "tcp_err", cres);
        sceNetInetClose(sock);
        return -3;
    }

    /* 3. BearSSL TLS 1.2 handshake (verified first; fallback to NO_VERIFY if PSP RTC/CA fails) */
    int ssl_h = arkSslConnect(sock, c->host, ARK_SSL_FLAG_NONE);
    if (ssl_h < 0) {
        /* Retry with NO_VERIFY on a fresh TCP socket if cert/clock failed */
        sceNetInetClose(sock);
        sock = sceNetInetSocket(AF_INET, SOCK_STREAM, 0);
        if (sock < 0) {
            ark_ssl_log_line(c->host, "sock2_err", sock);
            return -4;
        }
        sceNetInetSetsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, tv, sizeof(tv));
        sceNetInetSetsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, tv, sizeof(tv));
        if (sceNetInetConnect(sock, (struct sockaddr *)&sin, sizeof(sin)) < 0) {
            ark_ssl_log_line(c->host, "tcp2_err", -5);
            sceNetInetClose(sock);
            return -5;
        }
        ssl_h = arkSslConnect(sock, c->host, ARK_SSL_FLAG_NO_VERIFY);
        if (ssl_h < 0) {
            ark_ssl_log_line(c->host, "tls_err", ssl_h);
            sceNetInetClose(sock);
            return -6;
        }
    }

    r->sock = sock;
    r->ssl_handle = ssl_h;

    /* 4. Build and send HTTP/1.1 request */
    char *reqbuf = (char *)ark_alloc(2048);
    if (!reqbuf) {
        close_req_transport(r);
        return -7;
    }

    int rlen = 0;
    const char *mstr = "GET";
    if (r->method == PSP_HTTP_METHOD_POST) mstr = "POST";
    else if (r->method == PSP_HTTP_METHOD_HEAD) mstr = "HEAD";

    buf_append_str(reqbuf, &rlen, 2048, mstr);
    buf_append_str(reqbuf, &rlen, 2048, " ");
    buf_append_str(reqbuf, &rlen, 2048, r->path);
    buf_append_str(reqbuf, &rlen, 2048, " HTTP/1.1\r\nHost: ");
    buf_append_str(reqbuf, &rlen, 2048, c->host);
    buf_append_str(reqbuf, &rlen, 2048, "\r\nUser-Agent: Mozilla/5.0 (PSP; ARK-5)\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n");

    if (c->extra_hdrs_len > 0)
        buf_append(reqbuf, &rlen, 2048, c->extra_hdrs, c->extra_hdrs_len);
    if (r->extra_hdrs_len > 0)
        buf_append(reqbuf, &rlen, 2048, r->extra_hdrs, r->extra_hdrs_len);

    if (data && datasize > 0) {
        char cl[24];
        format_u64_dec((u64)datasize, cl);
        buf_append_str(reqbuf, &rlen, 2048, "Content-Length: ");
        buf_append_str(reqbuf, &rlen, 2048, cl);
        buf_append_str(reqbuf, &rlen, 2048, "\r\n");
    }
    buf_append_str(reqbuf, &rlen, 2048, "\r\n");

    int w = arkSslWrite(r->ssl_handle, reqbuf, rlen);
    ark_free(reqbuf);
    if (w < 0) {
        ark_ssl_log_line(c->host, "write_err", w);
        close_req_transport(r);
        return -8;
    }

    if (data && datasize > 0) {
        if (arkSslWrite(r->ssl_handle, data, (int)datasize) < 0) {
            ark_ssl_log_line(c->host, "body_err", -9);
            close_req_transport(r);
            return -9;
        }
    }

    /* 5. Read response headers up to \r\n\r\n */
    char *hbuf = (char *)ark_alloc(MAX_RESP_HDR);
    if (!hbuf) {
        close_req_transport(r);
        return -10;
    }

    int total = 0;
    char *hdr_end = NULL;
    while (total < MAX_RESP_HDR - 1) {
        int n = arkSslRead(r->ssl_handle, hbuf + total, MAX_RESP_HDR - 1 - total);
        if (n <= 0) break;
        total += n;
        hbuf[total] = '\0';
        hdr_end = strstr(hbuf, "\r\n\r\n");
        if (hdr_end) break;
    }

    if (!hdr_end) {
        ark_ssl_log_line(c->host, "hdr_err", total);
        ark_free(hbuf);
        close_req_transport(r);
        return -11;
    }

    int hlen = (int)((hdr_end + 4) - hbuf);
    int extra = total - hlen;

    if (extra > 0) {
        r->leftover = (u8 *)ark_alloc((size_t)extra);
        if (r->leftover) {
            memcpy(r->leftover, hbuf + hlen, (size_t)extra);
            r->leftover_len = extra;
            r->leftover_pos = 0;
        }
    }

    hbuf[hlen] = '\0';
    r->resp_hdrs = hbuf;
    r->resp_hdrs_len = hlen;
    r->sent = 1;

    parse_response_headers(r);
    ark_ssl_log_line(c->host, "ok_http", r->status_code);
    return 0;
}

static int hook_SendRequest(int reqid, void *data, unsigned int datasize)
{
    if (is_vreq(reqid)) {
        return do_https_send(reqid, data, datasize);
    }
    return orig_SendRequest ? orig_SendRequest(reqid, data, datasize) : -1;
}

static int hook_SendRequestCache(int reqid, void *data, unsigned int datasize)
{
    if (is_vreq(reqid)) {
        return do_https_send(reqid, data, datasize);
    }
    return orig_SendRequestCache ? orig_SendRequestCache(reqid, data, datasize) : -1;
}

static int hook_GetStatusCode(int reqid, int *statuscode)
{
    if (is_vreq(reqid)) {
        VHttpsReq *r = g_reqs[reqid & VSLOT_MASK];
        if (statuscode) *statuscode = r->status_code;
        return 0;
    }
    return orig_GetStatusCode ? orig_GetStatusCode(reqid, statuscode) : -1;
}

static int hook_GetContentLength(int reqid, SceULong64 *contentlength)
{
    if (is_vreq(reqid)) {
        VHttpsReq *r = g_reqs[reqid & VSLOT_MASK];
        if (!r->has_content_length)
            return 0x80431071; /* SCE_HTTP_ERROR_NO_CONTENT_LENGTH */
        if (contentlength) *contentlength = (SceULong64)r->content_length;
        return 0;
    }
    return orig_GetContentLength ? orig_GetContentLength(reqid, contentlength) : -1;
}

static int hook_GetAllHeader(int reqid, unsigned char **header, unsigned int *headerSize)
{
    if (is_vreq(reqid)) {
        VHttpsReq *r = g_reqs[reqid & VSLOT_MASK];
        if (header) *header = (unsigned char *)r->resp_hdrs;
        if (headerSize) *headerSize = (unsigned int)r->resp_hdrs_len;
        return 0;
    }
    return orig_GetAllHeader ? orig_GetAllHeader(reqid, header, headerSize) : -1;
}

static int hook_ReadData(int reqid, void *data, unsigned int datasize)
{
    if (is_vreq(reqid)) {
        VHttpsReq *r = g_reqs[reqid & VSLOT_MASK];
        if (!data || datasize == 0) return 0;

        if (!r->chunked) {
            if (r->has_content_length) {
                if (r->body_read >= r->content_length)
                    return 0;
                u64 rem = r->content_length - r->body_read;
                if ((u64)datasize > rem)
                    datasize = (unsigned int)rem;
            }
            int n = req_raw_read(r, data, (int)datasize);
            if (n > 0) r->body_read += (u64)n;
            return (n < 0) ? 0 : n;
        }

        /* Transparent HTTP/1.1 chunked transfer decoder */
        if (r->chunk_eof)
            return 0;

        if (r->chunk_rem == 0) {
            char line[32];
            int ln = req_read_line(r, line, sizeof(line));
            if (ln <= 0) {
                r->chunk_eof = 1;
                return 0;
            }
            int csz = parse_hex_int(line);
            if (csz <= 0) {
                r->chunk_eof = 1;
                return 0;
            }
            r->chunk_rem = csz;
        }

        int to_read = ((int)datasize < r->chunk_rem) ? (int)datasize : r->chunk_rem;
        int n = req_raw_read(r, data, to_read);
        if (n <= 0) {
            r->chunk_eof = 1;
            return 0;
        }
        r->chunk_rem -= n;
        if (r->chunk_rem == 0) {
            /* Consume trailing \r\n after chunk */
            char crlf[4];
            req_read_line(r, crlf, sizeof(crlf));
        }
        return n;
    }
    return orig_ReadData ? orig_ReadData(reqid, data, datasize) : -1;
}

static int hook_AbortRequest(int reqid)
{
    if (is_vreq(reqid)) {
        VHttpsReq *r = g_reqs[reqid & VSLOT_MASK];
        close_req_transport(r);
        return 0;
    }
    return orig_AbortRequest ? orig_AbortRequest(reqid) : -1;
}

/* ------------------------------------------------------------------ */
/*  Safe User-Mode Function Hijacking (same address space)            */
/* ------------------------------------------------------------------ */

static int is_safe_prologue(u32 addr)
{
    if (addr < 0x08800000 || (addr & 3))
        return 0;
    /* Reject if either of the first 2 instructions is a jump or branch */
    for (int i = 0; i < 2; i++) {
        u32 ins = _lw(addr + i * 4);
        u32 op = (ins >> 26) & 0x3F;
        if (op == 0x01 || op == 0x02 || op == 0x03 ||
            (op >= 0x04 && op <= 0x07) || (op >= 0x14 && op <= 0x17)) {
            return 0;
        }
        if (op == 0x00 && ((ins & 0x3F) == 0x08 || (ins & 0x3F) == 0x09)) {
            return 0; /* jr / jalr */
        }
    }
    return 1;
}

/*
 * Pass-through hooks for sceHttp/sceHttps option & callback setters that take
 * a template/connection/request ID as arg0. On MIPS O32, forwarding 4 register
 * args preserves 1..4-argument calls transparently for non-virtual handles.
 */
#define DEFINE_VHANDLE_NOP_HOOK(name) \
    static int (*orig_##name)(int, u32, u32, u32) = NULL; \
    static int hook_##name(int id, u32 a1, u32 a2, u32 a3) { \
        if (is_vconn(id) || is_vreq(id)) return 0; \
        return orig_##name ? orig_##name(id, a1, a2, a3) : -1; \
    }

DEFINE_VHANDLE_NOP_HOOK(SetConnectTimeOut)
DEFINE_VHANDLE_NOP_HOOK(SetRecvTimeOut)
DEFINE_VHANDLE_NOP_HOOK(SetSendTimeOut)
DEFINE_VHANDLE_NOP_HOOK(SetResolveTimeOut)
DEFINE_VHANDLE_NOP_HOOK(SetResolveRetry)
DEFINE_VHANDLE_NOP_HOOK(EnableKeepAlive)
DEFINE_VHANDLE_NOP_HOOK(DisableKeepAlive)
DEFINE_VHANDLE_NOP_HOOK(EnableRedirect)
DEFINE_VHANDLE_NOP_HOOK(DisableRedirect)
DEFINE_VHANDLE_NOP_HOOK(EnableCookie)
DEFINE_VHANDLE_NOP_HOOK(DisableCookie)
DEFINE_VHANDLE_NOP_HOOK(EnableAuth)
DEFINE_VHANDLE_NOP_HOOK(DisableAuth)
DEFINE_VHANDLE_NOP_HOOK(EnableCache)
DEFINE_VHANDLE_NOP_HOOK(DisableCache)
DEFINE_VHANDLE_NOP_HOOK(DeleteHeader)
DEFINE_VHANDLE_NOP_HOOK(SetRedirectCallback)
DEFINE_VHANDLE_NOP_HOOK(SetAuthInfoCallback)
DEFINE_VHANDLE_NOP_HOOK(SetAuthInfoCB)
DEFINE_VHANDLE_NOP_HOOK(SetRecvBlockSize)
DEFINE_VHANDLE_NOP_HOOK(SetResHeaderMaxSize)
DEFINE_VHANDLE_NOP_HOOK(ChangeHttpVersion)
DEFINE_VHANDLE_NOP_HOOK(HttpsSetSslCallback)
DEFINE_VHANDLE_NOP_HOOK(HttpsEnableOption)
DEFINE_VHANDLE_NOP_HOOK(HttpsDisableOption)

static int (*orig_GetNetworkErrno)(int, int *) = NULL;
static int hook_GetNetworkErrno(int id, int *err)
{
    if (is_vconn(id) || is_vreq(id)) {
        if (err) *err = 0;
        return 0;
    }
    return orig_GetNetworkErrno ? orig_GetNetworkErrno(id, err) : -1;
}

static int (*orig_GetNetworkPspError)(int, int *) = NULL;
static int hook_GetNetworkPspError(int id, int *err)
{
    if (is_vconn(id) || is_vreq(id)) {
        if (err) *err = 0;
        return 0;
    }
    return orig_GetNetworkPspError ? orig_GetNetworkPspError(id, err) : -1;
}

static int (*orig_HttpsGetSslError)(int, int *, int *) = NULL;
static int hook_HttpsGetSslError(int id, int *err, int *detail)
{
    if (is_vconn(id) || is_vreq(id)) {
        if (err) *err = 0;
        if (detail) *detail = 0;
        return 0;
    }
    return orig_HttpsGetSslError ? orig_HttpsGetSslError(id, err, detail) : -1;
}

static int (*orig_IsRequestInCache)(int, int *) = NULL;
static int hook_IsRequestInCache(int id, int *flag)
{
    if (is_vreq(id)) {
        if (flag) *flag = 0;
        return 0;
    }
    return orig_IsRequestInCache ? orig_IsRequestInCache(id, flag) : -1;
}

static u32 find_http_export(const char *lib, u32 nid)
{
    u32 a = sctrlHENFindFunction("SceHttp_Library", lib, nid);
    if (!a) a = sctrlHENFindFunction("sceHTTP_Library", lib, nid);
    return a;
}

#define HOOK_HTTP_EXPORT(nid, hookfn, origptr) \
    do { \
        u32 _a = find_http_export("sceHttp", (nid)); \
        if (is_safe_prologue(_a)) { \
            HIJACK_FUNCTION(_a, (hookfn), (origptr)); \
            hooked++; \
        } \
    } while (0)

#define HOOK_HTTPS_EXPORT(nid, hookfn, origptr) \
    do { \
        u32 _a = find_http_export("sceHttps", (nid)); \
        if (is_safe_prologue(_a)) { \
            HIJACK_FUNCTION(_a, (hookfn), (origptr)); \
            hooked++; \
        } \
    } while (0)

int arkSslHookHttp(void)
{
    if (g_http_hooked)
        return g_http_hooked;

    int hooked = 0;
    HOOK_HTTP_EXPORT(NID_sceHttpCreateConnection,            hook_CreateConnection,        orig_CreateConnection);
    HOOK_HTTP_EXPORT(NID_sceHttpCreateConnectionWithURL,     hook_CreateConnectionWithURL, orig_CreateConnectionWithURL);
    HOOK_HTTP_EXPORT(NID_sceHttpDeleteConnection,            hook_DeleteConnection,        orig_DeleteConnection);
    HOOK_HTTP_EXPORT(NID_sceHttpCreateRequest,               hook_CreateRequest,           orig_CreateRequest);
    HOOK_HTTP_EXPORT(NID_sceHttpCreateRequestWithURL,        hook_CreateRequestWithURL,    orig_CreateRequestWithURL);
    HOOK_HTTP_EXPORT(NID_sceHttpDeleteRequest,               hook_DeleteRequest,           orig_DeleteRequest);
    HOOK_HTTP_EXPORT(NID_sceHttpAddExtraHeader,              hook_AddExtraHeader,          orig_AddExtraHeader);
    HOOK_HTTP_EXPORT(NID_sceHttpSendRequest,                 hook_SendRequest,             orig_SendRequest);
    HOOK_HTTP_EXPORT(NID_sceHttpSendRequestInCacheFirstMode, hook_SendRequestCache,        orig_SendRequestCache);
    HOOK_HTTP_EXPORT(NID_sceHttpGetStatusCode,               hook_GetStatusCode,           orig_GetStatusCode);
    HOOK_HTTP_EXPORT(NID_sceHttpGetContentLength,            hook_GetContentLength,        orig_GetContentLength);
    HOOK_HTTP_EXPORT(NID_sceHttpGetAllHeader,                hook_GetAllHeader,            orig_GetAllHeader);
    HOOK_HTTP_EXPORT(NID_sceHttpReadData,                    hook_ReadData,                orig_ReadData);
    HOOK_HTTP_EXPORT(NID_sceHttpAbortRequest,                hook_AbortRequest,            orig_AbortRequest);

    /* Virtual-handle option/callback/error hooks */
    HOOK_HTTP_EXPORT(0x8ACD1F73, hook_SetConnectTimeOut,    orig_SetConnectTimeOut);
    HOOK_HTTP_EXPORT(0x1F0FC3E3, hook_SetRecvTimeOut,       orig_SetRecvTimeOut);
    HOOK_HTTP_EXPORT(0x9988172D, hook_SetSendTimeOut,       orig_SetSendTimeOut);
    HOOK_HTTP_EXPORT(0x47940436, hook_SetResolveTimeOut,    orig_SetResolveTimeOut);
    HOOK_HTTP_EXPORT(0x03D9526F, hook_SetResolveRetry,      orig_SetResolveRetry);
    HOOK_HTTP_EXPORT(0x78A0D3EC, hook_EnableKeepAlive,      orig_EnableKeepAlive);
    HOOK_HTTP_EXPORT(0xC7EF2559, hook_DisableKeepAlive,     orig_DisableKeepAlive);
    HOOK_HTTP_EXPORT(0x0809C831, hook_EnableRedirect,       orig_EnableRedirect);
    HOOK_HTTP_EXPORT(0x1A0EBB69, hook_DisableRedirect,      orig_DisableRedirect);
    HOOK_HTTP_EXPORT(0x0DAFA58F, hook_EnableCookie,         orig_EnableCookie);
    HOOK_HTTP_EXPORT(0x0B12ABFB, hook_DisableCookie,        orig_DisableCookie);
    HOOK_HTTP_EXPORT(0x9FC5F10D, hook_EnableAuth,           orig_EnableAuth);
    HOOK_HTTP_EXPORT(0xAE948FEE, hook_DisableAuth,          orig_DisableAuth);
    HOOK_HTTP_EXPORT(0x59E6D16F, hook_EnableCache,          orig_EnableCache);
    HOOK_HTTP_EXPORT(0xCCBD167A, hook_DisableCache,         orig_DisableCache);
    HOOK_HTTP_EXPORT(0x15540184, hook_DeleteHeader,         orig_DeleteHeader);
    HOOK_HTTP_EXPORT(0xA4496DE5, hook_SetRedirectCallback,  orig_SetRedirectCallback);
    HOOK_HTTP_EXPORT(0x267618F4, hook_SetAuthInfoCallback,  orig_SetAuthInfoCallback);
    HOOK_HTTP_EXPORT(0x2A6C3296, hook_SetAuthInfoCB,        orig_SetAuthInfoCB);
    HOOK_HTTP_EXPORT(0x9668864C, hook_SetRecvBlockSize,     orig_SetRecvBlockSize);
    HOOK_HTTP_EXPORT(0xC98CBBA7, hook_SetResHeaderMaxSize,  orig_SetResHeaderMaxSize);
    HOOK_HTTP_EXPORT(0xC6330B0D, hook_ChangeHttpVersion,    orig_ChangeHttpVersion);
    HOOK_HTTP_EXPORT(0xD081EC8F, hook_GetNetworkErrno,      orig_GetNetworkErrno);
    HOOK_HTTP_EXPORT(0x2255551E, hook_GetNetworkPspError,   orig_GetNetworkPspError);
    HOOK_HTTP_EXPORT(0x54E7DF75, hook_IsRequestInCache,     orig_IsRequestInCache);

    HOOK_HTTPS_EXPORT(0x569A1481, hook_HttpsSetSslCallback, orig_HttpsSetSslCallback);
    HOOK_HTTPS_EXPORT(0xBAC31BF1, hook_HttpsEnableOption,   orig_HttpsEnableOption);
    HOOK_HTTPS_EXPORT(0xB3FAF831, hook_HttpsDisableOption,  orig_HttpsDisableOption);
    HOOK_HTTPS_EXPORT(0xAB1540D5, hook_HttpsGetSslError,    orig_HttpsGetSslError);

    if (hooked > 0) {
        sctrlFlushCache();
        g_http_hooked = hooked;
    }
    ark_ssl_log_line("ArkSSL", "hooked", hooked);
    return hooked;
}
