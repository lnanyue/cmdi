/*
 * cmdi_wafd.c — 基于 libcmdi（命令检测引擎）+ libcmdi_http（WAF 适配层）的 HTTP 检测/拦截服务
 *
 * 形态：多线程固定工作池 + 有界队列 + 反向代理（可选后端）/ 纯检测模式。
 * 能力：
 *   - 请求读取：Content-Length 与 Transfer-Encoding: chunked（有界去分块）
 *   - 检测：调用 WAF 适配层 cmdi_http_inspect（逐参数有界解码 + 引擎 cmdi_eval 求值，零堆分配热路径）
 *   - 决策：score >= block 返回 403 JSON；score >= warn 透传并加 X-CMDI-Action: warn
 *
 * 形态：多线程固定工作池 + 有界队列 + 反向代理（可选后端）/ 纯检测模式。
 * 能力：
 *   - 请求读取：Content-Length 与 Transfer-Encoding: chunked（有界去分块）
 *   - 检测：调用 cmdi_http_inspect（逐参数有界解码 + 引擎求值，零堆分配热路径）
 *   - 决策：score >= block 返回 403 JSON；score >= warn 透传并加 X-CMDI-Action: warn
 *   - 管理面：GET /metrics（Prometheus 文本）、GET /healthz（JSON：规则摘要/版本）
 *   - 可观测：JSON 行访问日志（stdout，可用 --log 指定文件）；--quiet 关闭
 *   - 热加载：SIGHUP 重新加载规则包，校验失败保留旧规则并计数
 *   - 优雅退出：SIGTERM/SIGINT 停止 accept、排空队列、join 工作线程
 *   - 资源上限：头 + 体总缓冲有界（max_body + 64 KiB），连接收发超时（SO_RCVTIMEO/SNDTIMEO），
 *              队满直接 503 关闭，避免慢速攻击/内存放大
 *
 * 仅用于参考部署；生产环境建议前置 TLS/HTTP2 终结层（Nginx/Envoy）再转发到本服务。
 */
#define _POSIX_C_SOURCE 200809L
#include "cmdi.h"
#include "cmdi_http.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define WAFD_QUEUE_CAP   1024
#define WAFD_HDR_MAX     (64u * 1024u)
#define WAFD_RESP_MAX    (2u * 1024u * 1024u)
#define WAFD_DEFAULT_WORKERS 8u

/* ==================== 配置与全局状态 ==================== */
typedef struct {
    const char *rules_path;
    char listen_addr[128];
    char backend_addr[128];
    int  has_backend;
    uint32_t max_body;
    uint32_t warn_score;
    uint32_t block_score;
    uint32_t workers;
    uint32_t timeout_ms;
    const char *log_path;
    int  quiet;
} WafdConfig;

static WafdConfig g_cfg;

static pthread_rwlock_t g_rules_lock = PTHREAD_RWLOCK_INITIALIZER;
static cmdi_ruleset_t  *g_rules = NULL;
static cmdi_ruleset_t  *g_old_rules[16];
static size_t g_old_rule_cnt = 0;

static pthread_mutex_t g_log_lock = PTHREAD_MUTEX_INITIALIZER;
static FILE *g_log = NULL;

/* 指标（原子计数，无锁热路径） */
static _Atomic uint64_t m_requests, m_blocked, m_warned, m_errors, m_errors_http, m_reloads, m_reload_fail;
static _Atomic uint64_t m_dur_sum_ns;
static _Atomic uint64_t m_buckets[9]; /* <1ms,<5ms,<10ms,<25ms,<50ms,<100ms,<250ms,<500ms,>=500ms */
static _Atomic uint64_t m_status_2xx, m_status_4xx, m_status_5xx;

static int g_sig_pipe[2] = {-1, -1};
static _Atomic int g_stop = 0;

/* 工作队列 */
typedef struct {
    int fds[WAFD_QUEUE_CAP];
    size_t head, tail, len;
    pthread_mutex_t mu;
    pthread_cond_t cv;
} FdQueue;
static FdQueue g_q;

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}
static uint64_t now_unix_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

/* ==================== 日志（JSON 行） ==================== */
static void log_esc(FILE *f, const char *s) {
    if (!s) { fputs("-", f); return; }
    fputc('"', f);
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p == '"' || *p == '\\') { fputc('\\', f); fputc((int)*p, f); }
        else if (*p < 0x20 || *p >= 0x7f) { fprintf(f, "\\u%04x", (unsigned)*p); }
        else fputc((int)*p, f);
    }
    fputc('"', f);
}
static void log_line(const char *ev, const char *client, const char *method, const char *target,
                     int status, const cmdi_http_result_t *r, uint64_t dur_ns) {
    if (!g_log) return;
    pthread_mutex_lock(&g_log_lock);
    FILE *f = g_log;
    fprintf(f, "{\"ts\":%llu,\"ev\":\"%s\",\"client\":", (unsigned long long)now_unix_ms(), ev);
    log_esc(f, client);
    fputs(",\"method\":", f); log_esc(f, method);
    fputs(",\"target\":", f); log_esc(f, target);
    fprintf(f, ",\"status\":%d,\"score\":%u,\"level\":\"%s\",\"reason\":",
            status, r ? (unsigned)r->score : 0u, r ? cmdi_level_name(r->level) : "NONE");
    log_esc(f, r && r->top_reason ? r->top_reason : NULL);
    fputs(",\"param\":", f); log_esc(f, r && r->top_param[0] ? r->top_param : NULL);
    fputs(",\"cmd\":", f); log_esc(f, r && r->top_cmd[0] ? r->top_cmd : NULL);
    fprintf(f, ",\"src\":\"%s\",\"duration_us\":%llu}\n",
            r ? cmdi_http_src_name(r->top_source) : "path",
            (unsigned long long)(dur_ns / 1000ull));
    fflush(f);
    pthread_mutex_unlock(&g_log_lock);
}

/* ==================== 指标 ==================== */
static void metrics_bucket(uint64_t ns, _Atomic uint64_t *b) {
    if (ns < 1000000ull) atomic_fetch_add(&b[0], 1);
    else if (ns < 5000000ull) atomic_fetch_add(&b[1], 1);
    else if (ns < 10000000ull) atomic_fetch_add(&b[2], 1);
    else if (ns < 25000000ull) atomic_fetch_add(&b[3], 1);
    else if (ns < 50000000ull) atomic_fetch_add(&b[4], 1);
    else if (ns < 100000000ull) atomic_fetch_add(&b[5], 1);
    else if (ns < 250000000ull) atomic_fetch_add(&b[6], 1);
    else if (ns < 500000000ull) atomic_fetch_add(&b[7], 1);
    else atomic_fetch_add(&b[8], 1);
}
static void metrics_render(char *out, size_t cap) {
    uint64_t req = atomic_load(&m_requests), blk = atomic_load(&m_blocked);
    uint64_t wrn = atomic_load(&m_warned), err = atomic_load(&m_errors);
    uint64_t ehttp = atomic_load(&m_errors_http);
    uint64_t sum = atomic_load(&m_dur_sum_ns);
    uint64_t rel = atomic_load(&m_reloads), relf = atomic_load(&m_reload_fail);
    size_t n = 0;
    struct { const char *le; size_t idx; } b[9] = {
        {"0.001", 0}, {"0.005", 1}, {"0.01", 2}, {"0.025", 3}, {"0.05", 4},
        {"0.1", 5}, {"0.25", 6}, {"0.5", 7}, {"+Inf", 8}
    };
    n += (size_t)snprintf(out + n, cap - n,
        "# HELP cmdi_requests_total Total HTTP requests inspected.\n"
        "# TYPE cmdi_requests_total counter\n"
        "cmdi_requests_total %llu\n"
        "# HELP cmdi_blocked_total Requests blocked (score >= block_score).\n"
        "# TYPE cmdi_blocked_total counter\n"
        "cmdi_blocked_total %llu\n"
        "# HELP cmdi_warned_total Requests at/above warn_score.\n"
        "# TYPE cmdi_warned_total counter\n"
        "cmdi_warned_total %llu\n"
        "# HELP cmdi_errors_total Internal/protocol errors.\n"
        "# TYPE cmdi_errors_total counter\n"
        "cmdi_errors_total %llu\n"
        "cmdi_errors_http_total %llu\n"
        "# HELP cmdi_rule_reloads_total Successful SIGHUP rule reloads.\n"
        "# TYPE cmdi_rule_reloads_total counter\n"
        "cmdi_rule_reloads_total %llu\n"
        "cmdi_rule_reload_failures_total %llu\n",
        (unsigned long long)req, (unsigned long long)blk, (unsigned long long)wrn,
        (unsigned long long)err, (unsigned long long)ehttp,
        (unsigned long long)rel, (unsigned long long)relf);
    n += (size_t)snprintf(out + n, cap - n,
        "# HELP cmdi_request_duration_seconds HTTP inspection duration.\n"
        "# TYPE cmdi_request_duration_seconds histogram\n");
    uint64_t cum = 0;
    for (int i = 0; i < 9; i++) {
        cum += atomic_load(&m_buckets[b[i].idx]);
        n += (size_t)snprintf(out + n, cap - n,
            "cmdi_request_duration_seconds_bucket{le=\"%s\"} %llu\n",
            b[i].le, (unsigned long long)cum);
    }
    n += (size_t)snprintf(out + n, cap - n,
        "cmdi_request_duration_seconds_sum %llu\n"
        "cmdi_request_duration_seconds_count %llu\n"
        "cmdi_http_status_2xx_total %llu\n"
        "cmdi_http_status_4xx_total %llu\n"
        "cmdi_http_status_5xx_total %llu\n",
        (unsigned long long)sum, (unsigned long long)req,
        (unsigned long long)atomic_load(&m_status_2xx),
        (unsigned long long)atomic_load(&m_status_4xx),
        (unsigned long long)atomic_load(&m_status_5xx));
}

/* ==================== 规则热加载 ==================== */
static int reload_rules(void) {
    cmdi_ruleset_t *nr = NULL;
    cmdi_status_t st = cmdi_ruleset_load_file(g_cfg.rules_path, &nr);
    if (st != CMDI_OK) {
        atomic_fetch_add(&m_reload_fail, 1);
        pthread_mutex_lock(&g_log_lock);
        if (g_log) {
            fprintf(g_log, "{\"ts\":%llu,\"ev\":\"reload_failed\",\"err\":\"%s\"}\n",
                    (unsigned long long)now_unix_ms(), cmdi_status_str(st));
            fflush(g_log);
        }
        pthread_mutex_unlock(&g_log_lock);
        return -1;
    }
    pthread_rwlock_wrlock(&g_rules_lock);
    if (g_rules && g_old_rule_cnt < sizeof(g_old_rules) / sizeof(g_old_rules[0]))
        g_old_rules[g_old_rule_cnt++] = g_rules; /* 保留旧包到进程退出，避免并发读 UAF */
    g_rules = nr;
    pthread_rwlock_unlock(&g_rules_lock);
    atomic_fetch_add(&m_reloads, 1);
    pthread_mutex_lock(&g_log_lock);
    if (g_log) {
        fprintf(g_log, "{\"ts\":%llu,\"ev\":\"reloaded\"}\n", (unsigned long long)now_unix_ms());
        fflush(g_log);
    }
    pthread_mutex_unlock(&g_log_lock);
    return 0;
}

/* ==================== socket 工具 ==================== */
static int send_all(int fd, const void *buf, size_t len) {
    const char *p = (const char *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t w = send(fd, p + off, len - off, 0);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (w == 0) return -1;
        off += (size_t)w;
    }
    return 0;
}
static void send_simple(int fd, int code, const char *ctype, const char *body,
                        const char *action, unsigned score, int keep_alive) {
    size_t blen = strlen(body);
    char hdr[768];
    const char *reason = code == 200 ? "OK" : code == 403 ? "Forbidden" :
                         code == 404 ? "Not Found" : code == 413 ? "Payload Too Large" :
                         code == 431 ? "Request Header Fields Too Large" :
                         code == 502 ? "Bad Gateway" : code == 503 ? "Service Unavailable" : "Error";
    char extra[128];
    extra[0] = '\0';
    if (action)
        snprintf(extra, sizeof extra, "X-CMDI-Action: %s\r\nX-CMDI-Score: %u\r\n", action, score);
    int n = snprintf(hdr, sizeof hdr,
                     "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\n"
                     "%sConnection: %s\r\n\r\n",
                     code, reason, ctype, blen, extra, keep_alive ? "keep-alive" : "close");
    if (n > 0) (void)send_all(fd, hdr, (size_t)n);
    (void)send_all(fd, body, blen);
}
/* 4xx 错误响应：统一 JSON 错误体 + 计数 */
static void reject(int fd, int code, const char *err, int keep_alive) {
    char body[160];
    snprintf(body, sizeof body, "{\"error\":\"%s\"}", err);
    send_simple(fd, code, "application/json", body, NULL, 0, keep_alive);
    atomic_fetch_add(&m_status_4xx, 1);
}
static const char *peer_str(const struct sockaddr_storage *ss, char *out, size_t cap) {
    if (ss->ss_family == AF_INET) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)ss;
        if (inet_ntop(AF_INET, &a->sin_addr, out, (socklen_t)cap)) return out;
    } else if (ss->ss_family == AF_INET6) {
        const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)ss;
        if (inet_ntop(AF_INET6, &a->sin6_addr, out, (socklen_t)cap)) return out;
    }
    snprintf(out, cap, "unknown");
    return out;
}

/* ==================== HTTP 报文解析辅助（头部/请求行解析复用 cmdi_http.h） ==================== */
/* 在 [from, used) 中查找 CRLF，找到返回 1 并给出偏移，否则返回 0（需要更多数据） */
static int crlf_find(const char *buf, size_t from, size_t used, size_t *at) {
    for (size_t e = from; e + 1 < used; e++) {
        if (buf[e] == '\r' && buf[e + 1] == '\n') { *at = e; return 1; }
    }
    return 0;
}

/* 解析 chunk 行首的十六进制长度（允许 ;ext 或空白截断）；非法或超 cap 返回 -1 */
static int chunk_hex_parse(const char *buf, size_t p, size_t line_end, size_t cap, size_t *x_out) {
    size_t x = 0;
    int any = 0;
    for (size_t i = p; i < line_end; i++) {
        char c = buf[i];
        if (c == ';' || c == ' ' || c == '\t') break;
        int d;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (c >= 'a' && c <= 'f') d = 10 + c - 'a';
        else if (c >= 'A' && c <= 'F') d = 10 + c - 'A';
        else return -1;
        x = (x << 4) | (size_t)d;
        any = 1;
        if (x > cap) return -1;
    }
    if (!any) return -1;
    *x_out = x;
    return 0;
}

/* 末尾 chunk 后的 trailer 段：直到空行。完成返回 1 并回填 end_off，需要更多数据返回 0 */
static int chunk_trailer_done(const char *buf, size_t q, size_t used, size_t *end_off) {
    for (;;) {
        if (q + 1 >= used) return 0;
        if (buf[q] == '\r' && buf[q + 1] == '\n') { *end_off = q + 2; return 1; }
        size_t t = 0;
        if (!crlf_find(buf, q, used, &t)) return 0;
        q = t + 2;
    }
}

/* 检查 chunked 报文完整性；完整返回 1 并给出报文结束偏移与解码长度；需要更多数据返回 0；非法 -1 */
static int chunked_scan(const char *buf, size_t start, size_t used, size_t cap,
                        size_t *end_off, char *dbuf, size_t *dlen_out) {
    size_t p = start, out = 0;
    for (;;) {
        size_t line_end = 0;
        if (!crlf_find(buf, p, used, &line_end)) return 0;
        size_t x = 0;
        if (chunk_hex_parse(buf, p, line_end, cap, &x) != 0) return -1;
        size_t q = line_end + 2;
        if (x == 0) {
            if (!chunk_trailer_done(buf, q, used, end_off)) return 0;
            *dlen_out = out;
            return 1;
        }
        if (x > cap || q + x + 2 > used) return 0;
        if (out + x > cap) return -1;
        memcpy(dbuf + out, buf + q, x);
        out += x;
        if (!(buf[q + x] == '\r' && buf[q + x + 1] == '\n')) return -1;
        p = q + x + 2;
    }
}

/* ==================== 后端转发 ==================== */
static int backend_request(const char *req, size_t len, char *resp, size_t *resp_len) {
    char host[128], port[16];
    const char *colon = strchr(g_cfg.backend_addr, ':');
    if (!colon) return -1;
    size_t hl = (size_t)(colon - g_cfg.backend_addr);
    if (hl >= sizeof host) return -1;
    memcpy(host, g_cfg.backend_addr, hl); host[hl] = '\0';
    snprintf(port, sizeof port, "%s", colon + 1);

    struct addrinfo hints, *ai = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &ai) != 0) return -1;
    int fd = -1;
    for (struct addrinfo *p = ai; p; p = p->ai_next) {
        fd = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (fd < 0) continue;
        struct timeval tv;
        tv.tv_sec = (time_t)(g_cfg.timeout_ms / 1000u);
        tv.tv_usec = (suseconds_t)((g_cfg.timeout_ms % 1000u) * 1000u);
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
        if (connect(fd, p->ai_addr, p->ai_addrlen) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(ai);
    if (fd < 0) return -1;
    if (send_all(fd, req, len) != 0) { close(fd); return -1; }
    (void)shutdown(fd, SHUT_WR);
    size_t used = 0;
    while (used < WAFD_RESP_MAX) {
        ssize_t r = recv(fd, resp + used, WAFD_RESP_MAX - used, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (r == 0) break;
        used += (size_t)r;
    }
    close(fd);
    if (used == 0) return -1;
    *resp_len = used;
    return 0;
}

/* ==================== 连接处理 ==================== */
typedef struct {
    char  *buf;
    size_t cap;
    char  *dbuf;
    char  *resp;
} WorkerBuf;

typedef struct {
    int        fd;
    WorkerBuf *wb;
    const char *client;
    char      *buf;
    size_t     cap;
} Conn;

typedef struct {
    int    chunked;
    int    keepalive;
    size_t clen;
    char   method[16];
    char   target[512];
} ReqHead;

typedef struct {
    const char *ptr;
    size_t      len;
    size_t      raw_total;
} ReqBody;

/* 清掉 accept 继承的 O_NONBLOCK 并设置收发超时 */
static void conn_prepare(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    struct timeval tv;
    tv.tv_sec = (time_t)(g_cfg.timeout_ms / 1000u);
    tv.tv_usec = (suseconds_t)((g_cfg.timeout_ms % 1000u) * 1000u);
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
}

/* 追加读一次数据并补 NUL；返回 1 成功、0 EOF/错误 */
static int conn_recv_more(int fd, char *buf, size_t cap, size_t *used) {
    for (;;) {
        ssize_t r = recv(fd, buf + *used, cap - 1 - *used, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            return 0;
        }
        if (r == 0) return 0;
        *used += (size_t)r;
        buf[*used] = '\0';
        return 1;
    }
}

/* 读满请求头；成功返回 0，超限/对端关闭/错误返回 -1（431 已由本函数发送） */
static int conn_read_head(Conn *c, size_t *used, size_t *hend) {
    while (!cmdi_http_head_end(c->buf, *used, hend)) {
        if (*used >= WAFD_HDR_MAX) {
            reject(c->fd, 431, "header_too_large", 0);
            return -1;
        }
        if (!conn_recv_more(c->fd, c->buf, c->cap, used)) return -1;
    }
    if (*used > WAFD_HDR_MAX && *hend > WAFD_HDR_MAX) {
        reject(c->fd, 431, "header_too_large", 0);
        return -1;
    }
    return 0;
}

static int head_has_chunked(const char *buf, size_t hend) {
    const char *v = NULL;
    size_t vl = 0;
    return cmdi_http_header(buf, hend, "transfer-encoding", &v, &vl) &&
           vl >= 7 && strncasecmp(v + vl - 7, "chunked", 7) == 0;
}

static void copy_clamped(char *dst, size_t cap, const char *src, size_t slen) {
    size_t n = slen < cap - 1 ? slen : cap - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

/* 解析头部元数据；失败时已发送 400 并返回 -1 */
static int conn_parse_head(Conn *c, size_t hend, ReqHead *rh) {
    rh->chunked = head_has_chunked(c->buf, hend);
    rh->keepalive = 1;
    rh->clen = 0;
    const char *v = NULL;
    size_t vl = 0;
    if (!rh->chunked && cmdi_http_header(c->buf, hend, "content-length", &v, &vl)) {
        if (!cmdi_http_content_length(v, vl, &rh->clen)) {
            reject(c->fd, 400, "bad_content_length", 0);
            return -1;
        }
    }
    if (cmdi_http_header(c->buf, hend, "connection", &v, &vl) &&
        vl >= 5 && strncasecmp(v, "close", 5) == 0)
        rh->keepalive = 0;
    const char *mp = NULL, *tp = NULL;
    size_t ml = 0, tl = 0;
    if (!cmdi_http_request_line(c->buf, hend, &mp, &ml, &tp, &tl) ||
        (tl >= 5 && memcmp(tp, "HTTP/", 5) == 0)) {
        reject(c->fd, 400, "bad_request_line", 0);
        return -1;
    }
    copy_clamped(rh->method, sizeof rh->method, mp, ml);
    copy_clamped(rh->target, sizeof rh->target, tp, tl);
    return 0;
}

/* 读取并解码 chunked 体，成功后 rb->ptr 指向 wb->dbuf 中的“头部+去分块体” */
static int conn_read_chunked(Conn *c, size_t hend, size_t *used, ReqBody *rb) {
    for (;;) {
        size_t end_off = 0, dlen = 0;
        int rc = chunked_scan(c->buf, hend, *used, c->cap - hend, &end_off,
                              c->wb->dbuf + hend, &dlen);
        if (rc == 1) {
            memcpy(c->wb->dbuf, c->buf, hend);
            rb->ptr = c->wb->dbuf;
            rb->len = hend + dlen;
            rb->raw_total = end_off;
            return 0;
        }
        if (rc < 0) {
            reject(c->fd, 400, "bad_chunked", 0);
            return -1;
        }
        if (*used >= c->cap - 1) {
            reject(c->fd, 413, "payload_too_large", 0);
            return -1;
        }
        if (!conn_recv_more(c->fd, c->buf, c->cap, used)) return -1;
    }
}

/* 按 Content-Length 读满报文体 */
static int conn_read_clen(Conn *c, const ReqHead *rh, size_t hend, size_t *used, ReqBody *rb) {
    if (rh->clen > c->cap - hend - 1) {
        reject(c->fd, 413, "payload_too_large", 0);
        return -1;
    }
    size_t total = hend + rh->clen;
    while (*used < total) {
        if (!conn_recv_more(c->fd, c->buf, c->cap, used)) return -1;
    }
    rb->ptr = c->buf;
    rb->len = total;
    rb->raw_total = total;
    return 0;
}

static int conn_read_body(Conn *c, const ReqHead *rh, size_t hend, size_t *used, ReqBody *rb) {
    return rh->chunked ? conn_read_chunked(c, hend, used, rb)
                       : conn_read_clen(c, rh, hend, used, rb);
}

/* 调用适配层检测并记录延迟/请求计数（读锁保护规则集热切换） */
static void conn_inspect(const char *ptr, size_t len, cmdi_http_result_t *res,
                         cmdi_status_t *st, uint64_t *dur) {
    cmdi_http_opts_t opt;
    cmdi_http_opts_default(&opt);
    opt.max_body = g_cfg.max_body;
    opt.warn_score = (uint16_t)g_cfg.warn_score;
    opt.block_score = (uint16_t)g_cfg.block_score;
    uint64_t t0 = now_ns();
    pthread_rwlock_rdlock(&g_rules_lock);
    *st = cmdi_http_inspect(g_rules, ptr, len, &opt, res);
    pthread_rwlock_unlock(&g_rules_lock);
    *dur = now_ns() - t0;
    atomic_fetch_add(&m_requests, 1);
    atomic_fetch_add(&m_dur_sum_ns, *dur);
    metrics_bucket(*dur, m_buckets);
}

/* 本地管理端点（/metrics 与 /healthz 不转发后端）；命中返回 1 */
static int conn_control(Conn *c, const ReqHead *rh, const cmdi_http_result_t *res, uint64_t dur) {
    if (strcmp(rh->method, "GET") != 0) return 0;
    if (strcmp(rh->target, "/metrics") != 0 && strcmp(rh->target, "/healthz") != 0) return 0;
    char body[4096];
    const char *ctype = "text/plain; version=0.0.4";
    if (strcmp(rh->target, "/metrics") == 0) {
        metrics_render(body, sizeof body);
    } else {
        ctype = "application/json";
        cmdi_minfo_t mi;
        pthread_rwlock_rdlock(&g_rules_lock);
        if (g_rules) (void)cmdi_ruleset_info(g_rules, &mi);
        else memset(&mi, 0, sizeof mi);
        pthread_rwlock_unlock(&g_rules_lock);
        snprintf(body, sizeof body,
                 "{\"status\":\"ok\",\"version\":\"%s\",\"api\":%u,\"rules\":%u,"
                 "\"blob_size\":%u,\"checksum\":\"0x%08x\"}\n",
                 cmdi_version(), cmdi_api_version(), mi.rule_count, mi.blob_size, mi.checksum);
    }
    send_simple(c->fd, 200, ctype, body, NULL, res->score, rh->keepalive);
    atomic_fetch_add(&m_status_2xx, 1);
    log_line("request", c->client, rh->method, rh->target, 200, res, dur);
    return 1;
}

static void conn_block(Conn *c, const ReqHead *rh, const cmdi_http_result_t *res, uint64_t dur) {
    char body[512];
    snprintf(body, sizeof body,
             "{\"error\":\"command_injection_blocked\",\"score\":%u,\"reason\":\"%s\","
             "\"param\":\"%s\",\"cmd\":\"%s\"}\n",
             (unsigned)res->score, res->top_reason ? res->top_reason : "",
             res->top_param, res->top_cmd);
    send_simple(c->fd, 403, "application/json", body, "block", res->score, 0);
    atomic_fetch_add(&m_status_4xx, 1);
    log_line("request", c->client, rh->method, rh->target, 403, res, dur);
}

static void conn_forward(Conn *c, const ReqHead *rh, const ReqBody *rb,
                         const cmdi_http_result_t *res, uint64_t dur) {
    size_t rlen = 0;
    if (backend_request(rb->ptr, rb->len, c->wb->resp, &rlen) != 0) {
        send_simple(c->fd, 502, "application/json", "{\"error\":\"backend_unavailable\"}",
                    NULL, res->score, 0);
        atomic_fetch_add(&m_status_5xx, 1);
        log_line("request", c->client, rh->method, rh->target, 502, res, dur);
        return;
    }
    (void)send_all(c->fd, c->wb->resp, rlen);
    atomic_fetch_add(&m_status_2xx, 1);
    log_line("request", c->client, rh->method, rh->target, 200, res, dur);
}

static void conn_pass_local(Conn *c, const ReqHead *rh, const cmdi_http_result_t *res, uint64_t dur) {
    char body[256];
    snprintf(body, sizeof body, "{\"ok\":true,\"score\":%u}\n", (unsigned)res->score);
    send_simple(c->fd, 200, "application/json", body, res->warned ? "warn" : NULL,
                res->score, rh->keepalive);
    atomic_fetch_add(&m_status_2xx, 1);
    log_line("request", c->client, rh->method, rh->target, 200, res, dur);
}

/* 单请求决策分发；返回 1 表示保持连接继续处理下一请求，0 表示关闭连接 */
static int conn_dispatch(Conn *c, const ReqHead *rh, const ReqBody *rb,
                         const cmdi_http_result_t *res, cmdi_status_t st, uint64_t dur) {
    if (st != CMDI_OK) {
        atomic_fetch_add(&m_errors_http, 1);
        reject(c->fd, 400, "unparsable_request", rh->keepalive);
        log_line("request", c->client, rh->method, rh->target, 400, NULL, dur);
        return rh->keepalive;
    }
    if (res->warned) atomic_fetch_add(&m_warned, 1);
    if (res->blocked) atomic_fetch_add(&m_blocked, 1);
    if (conn_control(c, rh, res, dur)) return rh->keepalive;
    if (res->blocked) {
        conn_block(c, rh, res, dur);
        return 0;
    }
    if (g_cfg.has_backend) {
        conn_forward(c, rh, rb, res, dur);
        return 0;
    }
    conn_pass_local(c, rh, res, dur);
    return rh->keepalive;
}

/* 把缓冲区中已消费的 raw_total 字节移除，保留粘包的下一个请求 */
static void conn_next_request(char *buf, size_t *used, size_t raw_total) {
    size_t rest = *used - raw_total;
    if (rest) memmove(buf, buf + raw_total, rest);
    *used = rest;
}

static void handle_conn(int fd, WorkerBuf *wb, const char *client) {
    Conn c = { fd, wb, client, wb->buf, wb->cap };
    size_t used = 0;
    conn_prepare(fd);
    for (;;) {
        size_t hend = 0;
        if (conn_read_head(&c, &used, &hend) != 0) return;
        ReqHead rh;
        if (conn_parse_head(&c, hend, &rh) != 0) return;
        ReqBody rb;
        if (conn_read_body(&c, &rh, hend, &used, &rb) != 0) return;
        cmdi_http_result_t res;
        cmdi_status_t st;
        uint64_t dur = 0;
        conn_inspect(rb.ptr, rb.len, &res, &st, &dur);
        if (!conn_dispatch(&c, &rh, &rb, &res, st, dur)) return;
        conn_next_request(c.buf, &used, rb.raw_total);
    }
}

/* ==================== 线程与队列 ==================== */
static void queue_push(int fd) {
    pthread_mutex_lock(&g_q.mu);
    if (g_q.len >= WAFD_QUEUE_CAP) {
        pthread_mutex_unlock(&g_q.mu);
        send_simple(fd, 503, "application/json", "{\"error\":\"overloaded\"}", NULL, 0, 0);
        atomic_fetch_add(&m_status_5xx, 1);
        close(fd);
        return;
    }
    g_q.fds[g_q.tail] = fd;
    g_q.tail = (g_q.tail + 1) % WAFD_QUEUE_CAP;
    g_q.len++;
    pthread_cond_signal(&g_q.cv);
    pthread_mutex_unlock(&g_q.mu);
}
static int queue_pop(void) {
    pthread_mutex_lock(&g_q.mu);
    while (g_q.len == 0 && !atomic_load(&g_stop)) pthread_cond_wait(&g_q.cv, &g_q.mu);
    if (g_q.len == 0) { pthread_mutex_unlock(&g_q.mu); return -1; }
    int fd = g_q.fds[g_q.head];
    g_q.head = (g_q.head + 1) % WAFD_QUEUE_CAP;
    g_q.len--;
    pthread_mutex_unlock(&g_q.mu);
    return fd;
}
static void *worker_main(void *arg) {
    (void)arg;
    size_t cap = (size_t)g_cfg.max_body + WAFD_HDR_MAX + 8192u;
    WorkerBuf wb;
    wb.cap = cap;
    wb.buf = (char *)malloc(cap);
    wb.dbuf = (char *)malloc(cap);
    wb.resp = (char *)malloc(WAFD_RESP_MAX);
    if (!wb.buf || !wb.dbuf || !wb.resp) {
        free(wb.buf); free(wb.dbuf); free(wb.resp);
        atomic_fetch_add(&m_errors, 1);
        return NULL;
    }
    for (;;) {
        int fd = queue_pop();
        if (fd < 0) break;
        char client[64] = "unknown";
        struct sockaddr_storage ss;
        socklen_t sl = sizeof ss;
        if (getpeername(fd, (struct sockaddr *)&ss, &sl) == 0) (void)peer_str(&ss, client, sizeof client);
        handle_conn(fd, &wb, client);
        close(fd);
    }
    free(wb.buf); free(wb.dbuf); free(wb.resp);
    return NULL;
}

/* ==================== 信号处理 ==================== */
static void on_signal(int sig) {
    unsigned char c = (unsigned char)(sig == SIGHUP ? 'H' : 'S');
    if (g_sig_pipe[1] >= 0) {
        ssize_t r = write(g_sig_pipe[1], &c, 1);
        (void)r;
    }
}
static int listen_open(const char *addr) {
    char host[128], port[16];
    const char *colon = strrchr(addr, ':');
    if (!colon) { fprintf(stderr, "bad listen address: %s\n", addr); return -1; }
    size_t hl = (size_t)(colon - addr);
    if (hl >= sizeof host) return -1;
    if (hl == 0) snprintf(host, sizeof host, "0.0.0.0");
    else { memcpy(host, addr, hl); host[hl] = '\0'; }
    snprintf(port, sizeof port, "%s", colon + 1);
    struct addrinfo hints, *ai = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;
    if (getaddrinfo(host, port, &hints, &ai) != 0) return -1;
    int fd = -1;
    for (struct addrinfo *p = ai; p; p = p->ai_next) {
        fd = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (fd < 0) continue;
        int one = 1;
        (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        if (bind(fd, p->ai_addr, p->ai_addrlen) == 0 && listen(fd, 512) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(ai);
    if (fd >= 0) {
        int fl = fcntl(fd, F_GETFL, 0);
        if (fl >= 0) (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    }
    return fd;
}

static void usage(const char *p) {
    fprintf(stderr,
        "usage: %s -r <rules.blob> [options]\n"
        "  -l <host:port>    listen address (default 127.0.0.1:8080)\n"
        "  -b <host:port>    optional reverse-proxy backend (without it: inspect-only 200)\n"
        "  --max-body N      max inspected/read body bytes (default %u)\n"
        "  --warn N          warn score (default 40)\n"
        "  --block N         block score (default 60)\n"
        "  --workers N       worker threads (default %u)\n"
        "  --timeout MS      socket read/write timeout ms (default 5000)\n"
        "  --log FILE        JSON access log destination (default stdout)\n"
        "  --quiet           disable access log\n"
        "  SIGHUP reloads rules, SIGTERM/SIGINT graceful shutdown\n",
        p, (unsigned)CMDI_HTTP_BODY_MAX_DEF, (unsigned)WAFD_DEFAULT_WORKERS);
}

enum {
    OPT_R = 0, OPT_L, OPT_B, OPT_MAXBODY, OPT_WARN, OPT_BLOCK,
    OPT_WORKERS, OPT_TIMEOUT, OPT_LOG, OPT_QUIET
};
static const char *const OPT_NAMES[] = {
    "-r", "-l", "-b", "--max-body", "--warn", "--block",
    "--workers", "--timeout", "--log", "--quiet"
};

static int opt_lookup(const char *a) {
    for (size_t i = 0; i < sizeof OPT_NAMES / sizeof OPT_NAMES[0]; i++) {
        if (strcmp(a, OPT_NAMES[i]) == 0) return (int)i;
    }
    return -1;
}

static void opt_apply(int id, const char *val) {
    switch (id) {
    case OPT_R: g_cfg.rules_path = val; break;
    case OPT_L: snprintf(g_cfg.listen_addr, sizeof g_cfg.listen_addr, "%s", val); break;
    case OPT_B:
        snprintf(g_cfg.backend_addr, sizeof g_cfg.backend_addr, "%s", val);
        g_cfg.has_backend = 1;
        break;
    case OPT_MAXBODY: g_cfg.max_body = (uint32_t)strtoul(val, NULL, 10); break;
    case OPT_WARN: g_cfg.warn_score = (uint32_t)strtoul(val, NULL, 10); break;
    case OPT_BLOCK: g_cfg.block_score = (uint32_t)strtoul(val, NULL, 10); break;
    case OPT_WORKERS: g_cfg.workers = (uint32_t)strtoul(val, NULL, 10); break;
    case OPT_TIMEOUT: g_cfg.timeout_ms = (uint32_t)strtoul(val, NULL, 10); break;
    default: g_cfg.log_path = val; break; /* OPT_LOG */
    }
}

static int wafd_parse_args(int argc, char **argv) {
    memset(&g_cfg, 0, sizeof g_cfg);
    g_cfg.max_body = CMDI_HTTP_BODY_MAX_DEF;
    g_cfg.warn_score = 40;
    g_cfg.block_score = 60;
    g_cfg.workers = WAFD_DEFAULT_WORKERS;
    g_cfg.timeout_ms = 5000;
    snprintf(g_cfg.listen_addr, sizeof g_cfg.listen_addr, "127.0.0.1:8080");
    for (int i = 1; i < argc; i++) {
        int id = opt_lookup(argv[i]);
        if (id == OPT_QUIET) { g_cfg.quiet = 1; continue; }
        if (id < 0 || i + 1 >= argc) return -1;
        opt_apply(id, argv[++i]);
    }
    if (!g_cfg.rules_path) return -1;
    if (g_cfg.workers == 0) g_cfg.workers = 1;
    if (g_cfg.workers > 256) g_cfg.workers = 256;
    if (g_cfg.max_body > 4u * 1024u * 1024u) g_cfg.max_body = 4u * 1024u * 1024u;
    if (g_cfg.timeout_ms == 0) g_cfg.timeout_ms = 5000;
    return 0;
}

static int wafd_load_rules(void) {
    cmdi_status_t st = cmdi_ruleset_load_file(g_cfg.rules_path, &g_rules);
    if (st != CMDI_OK) {
        fprintf(stderr, "failed to load rules '%s': %s\n", g_cfg.rules_path, cmdi_status_str(st));
        return -1;
    }
    return 0;
}

static int wafd_open_log(void) {
    if (g_cfg.quiet) { g_log = NULL; return 0; }
    if (!g_cfg.log_path) { g_log = stdout; return 0; }
    g_log = fopen(g_cfg.log_path, "a");
    if (!g_log) {
        fprintf(stderr, "cannot open log %s: %s\n", g_cfg.log_path, strerror(errno));
        return -1;
    }
    return 0;
}

static int wafd_setup_signals(void) {
    if (pipe(g_sig_pipe) != 0) { perror("pipe"); return -1; }
    /* 读写两端都必须非阻塞：读端阻塞会在处理完信号后卡死主循环 */
    (void)fcntl(g_sig_pipe[0], F_SETFL, O_NONBLOCK);
    (void)fcntl(g_sig_pipe[1], F_SETFL, O_NONBLOCK);
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    (void)sigaction(SIGHUP, &sa, NULL);
    (void)sigaction(SIGINT, &sa, NULL);
    (void)sigaction(SIGTERM, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);
    pthread_mutex_init(&g_q.mu, NULL);
    pthread_cond_init(&g_q.cv, NULL);
    return 0;
}

static void wafd_spawn_workers(pthread_t *th) {
    for (uint32_t i = 0; i < g_cfg.workers; i++) {
        if (pthread_create(&th[i], NULL, worker_main, NULL) != 0) {
            fprintf(stderr, "pthread_create failed\n");
            g_cfg.workers = i;
            break;
        }
    }
}

static void wafd_log_started(void) {
    if (!g_log) return;
    cmdi_minfo_t mi;
    (void)cmdi_ruleset_info(g_rules, &mi);
    fprintf(g_log, "{\"ts\":%llu,\"ev\":\"started\",\"version\":\"%s\",\"listen\":\"%s\","
            "\"backend\":\"%s\",\"rules\":%u,\"checksum\":\"0x%08x\",\"workers\":%u}\n",
            (unsigned long long)now_unix_ms(), cmdi_version(), g_cfg.listen_addr,
            g_cfg.has_backend ? g_cfg.backend_addr : "-", mi.rule_count, mi.checksum,
            (unsigned)g_cfg.workers);
    fflush(g_log);
}

static void wafd_handle_signals(void) {
    unsigned char c;
    while (read(g_sig_pipe[0], &c, 1) == 1) {
        if (c == 'H') (void)reload_rules();
        else atomic_store(&g_stop, 1);
    }
}

static void wafd_accept_all(int lfd) {
    for (;;) {
        int cfd = accept(lfd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        queue_push(cfd);
    }
}

static void wafd_serve(int lfd) {
    struct pollfd pfds[2];
    pfds[0].fd = lfd; pfds[0].events = POLLIN;
    pfds[1].fd = g_sig_pipe[0]; pfds[1].events = POLLIN;
    while (!atomic_load(&g_stop)) {
        int pr = poll(pfds, 2, 1000);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pfds[1].revents & POLLIN) wafd_handle_signals();
        if (pfds[0].revents & POLLIN) wafd_accept_all(lfd);
    }
}

static void wafd_shutdown(pthread_t *th) {
    atomic_store(&g_stop, 1);
    pthread_mutex_lock(&g_q.mu);
    pthread_cond_broadcast(&g_q.cv);
    pthread_mutex_unlock(&g_q.mu);
    /* 排空队列中已接收的连接 */
    for (;;) {
        int fd = -1;
        pthread_mutex_lock(&g_q.mu);
        if (g_q.len > 0) {
            fd = g_q.fds[g_q.head];
            g_q.head = (g_q.head + 1) % WAFD_QUEUE_CAP;
            g_q.len--;
        }
        pthread_mutex_unlock(&g_q.mu);
        if (fd < 0) break;
        close(fd);
    }
    for (uint32_t i = 0; i < g_cfg.workers; i++) (void)pthread_join(th[i], NULL);
    free(th);
    if (g_log) {
        fprintf(g_log, "{\"ts\":%llu,\"ev\":\"stopped\",\"requests\":%llu,\"blocked\":%llu}\n",
                (unsigned long long)now_unix_ms(),
                (unsigned long long)atomic_load(&m_requests),
                (unsigned long long)atomic_load(&m_blocked));
        fflush(g_log);
        if (g_log != stdout) fclose(g_log);
    }
    if (g_rules) cmdi_ruleset_free(g_rules);
    for (size_t i = 0; i < g_old_rule_cnt; i++) cmdi_ruleset_free(g_old_rules[i]);
    close(g_sig_pipe[0]);
    close(g_sig_pipe[1]);
}

int main(int argc, char **argv) {
    if (wafd_parse_args(argc, argv) != 0) { usage(argv[0]); return 2; }
    if (wafd_load_rules() != 0) return 1;
    if (wafd_open_log() != 0) return 1;
    if (wafd_setup_signals() != 0) return 1;
    int lfd = listen_open(g_cfg.listen_addr);
    if (lfd < 0) { fprintf(stderr, "cannot listen on %s\n", g_cfg.listen_addr); return 1; }
    pthread_t *th = (pthread_t *)calloc(g_cfg.workers, sizeof(pthread_t));
    if (!th) return 1;
    wafd_spawn_workers(th);
    wafd_log_started();
    wafd_serve(lfd);
    close(lfd);
    wafd_shutdown(th);
    return 0;
}
