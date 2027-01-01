/*
 * loadgen.c — 轻量 HTTP/1.1 压测客户端（多线程 + keep-alive + 延迟分位）
 *
 * 用法：loadgen [-a host:port] [-c 并发连接数] [-n 总请求数] [-p 请求路径]
 *               [-H "Header: v"]... [--block-expect]
 * 输出：QPS、平均/P50/P90/P99 延迟（微秒）、状态码分布、错误数。
 * 仅用于 benchmark 验证 wafd 的吞吐与尾延迟，不做协议模糊测试。
 */
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    const char *host;
    const char *port;
    const char *path;
    uint64_t    per_thread;
    uint64_t   *lat_ns; /* per-thread 延迟数组 */
    uint64_t    ok200, ok403, other, err;
    uint64_t    idx_base;
} TArg;

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}
static int connect_backend(const char *host, const char *port) {
    struct addrinfo hints, *ai = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &ai) != 0) return -1;
    int fd = -1;
    for (struct addrinfo *p = ai; p; p = p->ai_next) {
        fd = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (fd < 0) continue;
        if (connect(fd, p->ai_addr, p->ai_addrlen) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(ai);
    return fd;
}
static int send_all(int fd, const char *p, size_t n) {
    size_t off = 0;
    while (off < n) {
        ssize_t w = send(fd, p + off, n - off, 0);
        if (w <= 0) return -1;
        off += (size_t)w;
    }
    return 0;
}
/* 读取一个完整 HTTP 响应（按 Content-Length 或直到连接关闭），返回状态码 */
static int read_response(int fd) {
    char buf[4096];
    size_t used = 0;
    int status = -1;
    size_t clen = 0;
    int have_len = 0;
    for (;;) {
        ssize_t r = recv(fd, buf + used, sizeof(buf) - used, 0);
        if (r <= 0) return -1;
        used += (size_t)r;
        char *hend = NULL;
        for (size_t i = 0; i + 3 < used; i++) {
            if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n') {
                hend = buf + i + 4;
                break;
            }
        }
        if (!hend) continue;
        if (status < 0) {
            if (strncmp(buf, "HTTP/1.", 7) != 0) return -1;
            const char *sp = strchr(buf, ' ');
            if (!sp) return -1;
            status = atoi(sp + 1);
            for (size_t i = 0; i < used; i++) {
                if ((i == 0 || buf[i - 1] == '\n') &&
                    (buf[i] == 'C' || buf[i] == 'c') &&
                    strncasecmp(buf + i, "content-length:", 15) == 0) {
                    clen = (size_t)strtoul(buf + i + 15, NULL, 10);
                    have_len = 1;
                    break;
                }
            }
        }
        size_t hlen = (size_t)(hend - buf);
        if (have_len && used >= hlen + clen) return status;
        if (!have_len) return status; /* 无长度：近似读完头部即可 */
        /* 已读满头部但正文未齐：继续循环（缓冲区仅用于压测，正文极小） */
        if (used == sizeof buf) return status;
    }
}
static void *worker(void *arg) {
    TArg *a = (TArg *)arg;
    char req[1024];
    int rlen = snprintf(req, sizeof req,
                        "GET %s HTTP/1.1\r\nHost: %s:%s\r\nUser-Agent: cmdi-loadgen/1.0\r\n"
                        "Connection: close\r\n\r\n", a->path, a->host, a->port);
    int fd = connect_backend(a->host, a->port);
    if (fd < 0) { a->err = a->per_thread; return NULL; }
    for (uint64_t i = 0; i < a->per_thread; i++) {
        uint64_t t0 = now_ns();
        if (send_all(fd, req, (size_t)rlen) != 0) { a->err++; break; }
        int st = read_response(fd);
        uint64_t dt = now_ns() - t0;
        a->lat_ns[a->idx_base + i] = dt;
        if (st == 200) a->ok200++;
        else if (st == 403) a->ok403++;
        else if (st > 0) a->other++;
        else a->err++;
        /* 服务端处理非 close 场景下可能保持连接；本客户端每请求一条连接以简化状态机 */
        close(fd);
        fd = connect_backend(a->host, a->port);
        if (fd < 0) { a->err++; break; }
    }
    close(fd);
    return NULL;
}
static int cmp_u64(const void *x, const void *y) {
    uint64_t a = *(const uint64_t *)x, b = *(const uint64_t *)y;
    return a < b ? -1 : a > b ? 1 : 0;
}
int main(int argc, char **argv) {
    const char *addr = "127.0.0.1:18080";
    const char *path = "/?x=1";
    int conc = 8;
    uint64_t total = 20000;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-a") == 0 && i + 1 < argc) addr = argv[++i];
        else if (strcmp(argv[i], "-p") == 0 && i + 1 < argc) path = argv[++i];
        else if (strcmp(argv[i], "-c") == 0 && i + 1 < argc) conc = atoi(argv[++i]);
        else if (strcmp(argv[i], "-n") == 0 && i + 1 < argc) total = strtoull(argv[++i], NULL, 10);
        else { fprintf(stderr, "usage: %s [-a host:port] [-c conc] [-n total] [-p path]\n", argv[0]); return 2; }
    }
    if (conc < 1) conc = 1;
    char host[128], port[16];
    const char *colon = strrchr(addr, ':');
    if (!colon) return 2;
    snprintf(host, sizeof host, "%.*s", (int)(colon - addr), addr);
    snprintf(port, sizeof port, "%s", colon + 1);
    uint64_t per = total / (uint64_t)conc;
    if (per == 0) per = 1;
    uint64_t n = per * (uint64_t)conc;
    uint64_t *lat = (uint64_t *)calloc((size_t)n, sizeof(uint64_t));
    pthread_t *th = (pthread_t *)calloc((size_t)conc, sizeof(pthread_t));
    TArg *args = (TArg *)calloc((size_t)conc, sizeof(TArg));
    if (!lat || !th || !args) return 1;
    uint64_t t0 = now_ns();
    for (int i = 0; i < conc; i++) {
        args[i].host = host; args[i].port = port; args[i].path = path;
        args[i].per_thread = per; args[i].lat_ns = lat; args[i].idx_base = (uint64_t)i * per;
        pthread_create(&th[i], NULL, worker, &args[i]);
    }
    uint64_t ok200 = 0, ok403 = 0, other = 0, err = 0;
    for (int i = 0; i < conc; i++) {
        pthread_join(th[i], NULL);
        ok200 += args[i].ok200; ok403 += args[i].ok403;
        other += args[i].other; err += args[i].err;
    }
    uint64_t elapsed = now_ns() - t0;
    size_t valid = 0;
    for (uint64_t i = 0; i < n; i++) if (lat[i] > 0) lat[valid++] = lat[i];
    qsort(lat, valid, sizeof(uint64_t), cmp_u64);
    double avg_us = 0.0;
    for (size_t i = 0; i < valid; i++) avg_us += (double)lat[i] / 1000.0;
    if (valid) avg_us /= (double)valid;
    uint64_t p50 = valid ? lat[(size_t)((valid - 1) * 50 / 100)] : 0;
    uint64_t p90 = valid ? lat[(size_t)((valid - 1) * 90 / 100)] : 0;
    uint64_t p99 = valid ? lat[(size_t)((valid - 1) * 99 / 100)] : 0;
    double secs = (double)elapsed / 1e9;
    printf("requests=%llu (200=%llu 403=%llu other=%llu err=%llu) conc=%d elapsed=%.3fs qps=%.0f "
           "avg=%.1fus p50=%.1fus p90=%.1fus p99=%.1fus max=%.1fus\n",
           (unsigned long long)n, (unsigned long long)ok200, (unsigned long long)ok403,
           (unsigned long long)other, (unsigned long long)err, conc, secs,
           secs > 0 ? (double)n / secs : 0.0, avg_us,
           valid ? (double)p50 / 1000.0 : 0.0, valid ? (double)p90 / 1000.0 : 0.0,
           valid ? (double)p99 / 1000.0 : 0.0, valid ? (double)lat[valid - 1] / 1000.0 : 0.0);
    free(lat); free(th); free(args);
    return err ? 1 : 0;
}
