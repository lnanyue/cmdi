/*
 * cmdi_cli.c — 命令行工具（独立可执行，不属于引擎库；使用 include/cmdi.h 公共 API，
 *              --http/--fuzz-http 模式额外链接 WAF 适配层 include/cmdi_http.h + libcmdi_http.a）
 *
 * 规则包为独立文件，运行期通过 -r <blob> 或环境变量 CMDI_RULES_BLOB 指定（默认 rules/cmdi_rules.blob）。
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "cmdi.h"
#include "cmdi_http.h"

#define DEFAULT_BLOB "rules/cmdi_rules.blob"

static const char *default_blob_path(void) {
    const char *env = getenv("CMDI_RULES_BLOB");
    return (env && *env) ? env : DEFAULT_BLOB;
}

/* ==================== 转义与文件工具 ==================== */
static int decode_escapes(const char *in, char *out, size_t cap) {
    if (!out || cap == 0) return 0;
    size_t o = 0;
    for (size_t i = 0; in[i]; i++) {
        if (in[i] == '\\' && in[i + 1]) {
            char n = in[i + 1];
            char rep = 0;
            if (n == 'n') rep = '\n';
            else if (n == 't') rep = '\t';
            else if (n == 'r') rep = '\r';
            else if (n == '\\') rep = '\\';
            if (rep) {
                if (o + 1 >= cap) break;
                out[o++] = rep;
                i++;
                continue;
            }
        }
        if (o + 1 >= cap) break; /* 预留 NUL，避免截断时越界 */
        out[o++] = in[i];
    }
    out[o] = '\0';
    return (int)o;
}

static unsigned char *read_whole_file(const char *path, size_t *out_len) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return NULL;
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return NULL; }
    long n = ftell(fp);
    if (n < 0 || fseek(fp, 0, SEEK_SET) != 0) { fclose(fp); return NULL; }
    unsigned char *buf = (unsigned char *)malloc((size_t)n + 1);
    if (!buf) { fclose(fp); return NULL; }
    size_t got = fread(buf, 1, (size_t)n, fp);
    fclose(fp);
    if (got != (size_t)n) { free(buf); return NULL; }
    buf[n] = 0;
    *out_len = (size_t)n;
    return buf;
}

static void print_result(const cmdi_result_t *r, const char *payload) {
    printf("[%-8s] score=%-3u obf=0x%02x syn=0x%04x cmd=%-12s reason=%-30s | %s\n",
           cmdi_level_name(r->level), r->score, r->obfusc, r->syntax,
           r->matched_cmd[0] ? r->matched_cmd : "-",
           r->reason ? r->reason : "-", payload);
}

static cmdi_ruleset_t *load_rules(const char *blob_path) {
    cmdi_ruleset_t *rs = NULL;
    cmdi_status_t st = cmdi_ruleset_load_file(blob_path, &rs);
    if (st != CMDI_OK) {
        fprintf(stderr, "load %s failed: %s\n", blob_path, cmdi_status_str(st));
        return NULL;
    }
    return rs;
}

/* ==================== 模式：规则包完整性辅助（变异 + 期望状态） ==================== */
static int status_from_name(const char *name, cmdi_status_t *out) {
    if (strcmp(name, "OK") == 0)       { *out = CMDI_OK; return 1; }
    if (strcmp(name, "ARG") == 0)      { *out = CMDI_ERR_ARG; return 1; }
    if (strcmp(name, "IO") == 0)       { *out = CMDI_ERR_IO; return 1; }
    if (strcmp(name, "SIZE") == 0)     { *out = CMDI_ERR_SIZE; return 1; }
    if (strcmp(name, "MAGIC") == 0)    { *out = CMDI_ERR_MAGIC; return 1; }
    if (strcmp(name, "VERSION") == 0)  { *out = CMDI_ERR_VERSION; return 1; }
    if (strcmp(name, "LAYOUT") == 0)   { *out = CMDI_ERR_LAYOUT; return 1; }
    if (strcmp(name, "CHECKSUM") == 0) { *out = CMDI_ERR_CHECKSUM; return 1; }
    if (strcmp(name, "CONTENT") == 0)  { *out = CMDI_ERR_CONTENT; return 1; }
    if (strcmp(name, "ALLOC") == 0)    { *out = CMDI_ERR_ALLOC; return 1; }
    return 0;
}

/* 对已加载 blob 做确定性变异（用例名称/期望状态由 rules/selftest.tsv 提供）；返回变异后长度，0=未知变异 */
static size_t apply_blob_mutation(const char *name, const unsigned char *orig, size_t n,
                                  unsigned char *mut) {
    if (n < 32) return 0;
    memcpy(mut, orig, n);
    size_t len = n;
    if (strcmp(name, "truncated") == 0)          len = n - 1;
    else if (strcmp(name, "bit-flip-tail") == 0) mut[n - 1] ^= 0xFF;
    else if (strcmp(name, "bad-magic") == 0)     mut[0] ^= 0xFF;
    else if (strcmp(name, "bad-version") == 0)   mut[4] = 99;
    else if (strcmp(name, "old-version-v2") == 0) mut[4] = 2;
    else if (strcmp(name, "bad-hash-mask") == 0) { mut[24] = 0xFF; mut[25] = 0xFF; }
    else if (strcmp(name, "pristine-copy") == 0) { /* 原样副本 */ }
    else return 0;
    return len;
}

/* ==================== 模式：自测（用例数据外置在 rules/selftest.tsv，运行期加载） ==================== */
/* 自测规范路径：$CMDI_SELFTEST_TSV 优先；否则取规则包同目录下的 selftest.tsv */
static const char *selftest_spec_path(const char *blob_path) {
    const char *env = getenv("CMDI_SELFTEST_TSV");
    if (env && *env) return env;
    static char buf[1024];
    const char *slash = strrchr(blob_path, '/');
    if (!slash) return "selftest.tsv";
    size_t dl = (size_t)(slash - blob_path);
    static const char suffix[] = "/selftest.tsv";
    if (dl + sizeof suffix > sizeof buf) return "rules/selftest.tsv";
    memcpy(buf, blob_path, dl);
    memcpy(buf + dl, suffix, sizeof suffix);
    return buf;
}

static int split_tsv6(char *line, char *f[6]) {
    int n = 0;
    char *p = line;
    f[n++] = p;
    while (*p) {
        if (*p == '\t') {
            *p = '\0';
            if (n >= 6) return -1;
            f[n++] = p + 1;
        }
        p++;
    }
    return n == 6 ? 6 : -1;
}

/* 剥离行尾 CR/LF（原地），返回剩余长度 */
static size_t strip_eol(char *line) {
    size_t l = strlen(line);
    while (l && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = '\0';
    return l;
}

/* 三段 TSV 行切分：label \t tech \t raw；不足三段返回 false */
static bool split_tsv3(char *line, char *f[3]) {
    char *t1 = strchr(line, '\t');
    if (!t1) return false;
    char *t2 = strchr(t1 + 1, '\t');
    if (!t2) return false;
    *t1 = '\0';
    *t2 = '\0';
    f[0] = line;
    f[1] = t1 + 1;
    f[2] = t2 + 1;
    return true;
}

static int parse_uint_field(const char *s, int *out) {
    if (!s || !*s) return 0;
    char *end = NULL;
    long v = strtol(s, &end, 10);
    if (!end || *end != '\0' || v < 0 || v > 100000) return 0;
    *out = (int)v;
    return 1;
}

static void expect_blob_status(const unsigned char *buf, size_t len, cmdi_status_t want,
                               const char *label, int *fails) {
    cmdi_ruleset_t *rs = NULL;
    cmdi_status_t st = cmdi_ruleset_load_memory(buf, len, &rs);
    if (rs) cmdi_ruleset_free(rs);
    if (st != want) {
        printf("FAIL  blob[%s]: got %s, want %s\n", label, cmdi_status_str(st), cmdi_status_str(want));
        (*fails)++;
        return;
    }
    if (want == CMDI_OK) printf("PASS  blob[%s]: accepted\n", label);
    else                 printf("PASS  blob[%s]: rejected with %s\n", label, cmdi_status_str(st));
}

#define SELFTEST_LINE 65536
#define SELFTEST_PAYLOAD 32768

static void selftest_eval_case(const cmdi_ruleset_t *rs, char *const f[6], char *payload,
                               int *fails, int *n_eval) {
    int mn = 0, mx = 0;
    if (!parse_uint_field(f[3], &mn) || !parse_uint_field(f[4], &mx) || mn > mx) {
        printf("FAIL  eval[%s]: bad score range\n", f[1]);
        (*fails)++;
        return;
    }
    int plen = decode_escapes(f[2], payload, SELFTEST_PAYLOAD);
    if (plen < 0) plen = 0;
    cmdi_result_t r;
    cmdi_eval(rs, payload, (size_t)plen, &r);
    int ok = (r.score >= (uint16_t)mn && r.score <= (uint16_t)mx);
    printf("%s  eval[%s]: score=%-3u %-8s (want %d..%d) | %s\n",
           ok ? "PASS" : "FAIL", f[1], r.score, cmdi_level_name(r.level), mn, mx, payload);
    if (!ok) (*fails)++;
    (*n_eval)++;
}

static void selftest_blob_case(const unsigned char *blob, size_t blob_len, unsigned char *mut,
                               char *const f[6], int *fails, int *n_blob) {
    cmdi_status_t want;
    if (!status_from_name(f[2], &want)) {
        printf("FAIL  blob[%s]: unknown expected status %s\n", f[1], f[2]);
        (*fails)++;
        return;
    }
    size_t mlen = apply_blob_mutation(f[1], blob, blob_len, mut);
    if (mlen == 0) {
        printf("FAIL  blob[%s]: unknown mutation\n", f[1]);
        (*fails)++;
        return;
    }
    expect_blob_status(mut, mlen, want, f[1], fails);
    (*n_blob)++;
}

/* 单行自测用例分派：eval / blob */
static void selftest_line(const cmdi_ruleset_t *rs, const unsigned char *blob, size_t blob_len,
                          unsigned char *mut, char *payload, char *line, int lineno,
                          int *fails, int *n_eval, int *n_blob) {
    if (lineno == 1) { /* 容忍带 BOM 的 UTF-8 TSV */
        const unsigned char *u = (const unsigned char *)line;
        if (u[0] == 0xEF && u[1] == 0xBB && u[2] == 0xBF)
            memmove(line, line + 3, strlen(line + 3) + 1);
    }
    strip_eol(line);
    if (line[0] == '#' || line[0] == '\0') return;
    char *f[6];
    if (split_tsv6(line, f) != 6) {
        printf("FAIL  line %d: expected 6 tab-separated fields\n", lineno);
        (*fails)++;
        return;
    }
    if (strcmp(f[0], "eval") == 0) {
        selftest_eval_case(rs, f, payload, fails, n_eval);
    } else if (strcmp(f[0], "blob") == 0) {
        selftest_blob_case(blob, blob_len, mut, f, fails, n_blob);
    } else {
        printf("FAIL  line %d: unknown kind %s\n", lineno, f[0]);
        (*fails)++;
    }
}

static int run_selftest(const char *blob_path) {
    int fails = 0, n_eval = 0, n_blob = 0;
    cmdi_ruleset_t *rs = NULL;
    cmdi_status_t st = cmdi_ruleset_load_file(blob_path, &rs);
    if (st != CMDI_OK) {
        printf("FAIL  load %s: %s\n", blob_path, cmdi_status_str(st));
        return 1;
    }
    printf("ruleset loaded: %s\n", blob_path);

    size_t blob_len = 0;
    unsigned char *blob = read_whole_file(blob_path, &blob_len);
    if (!blob) {
        printf("FAIL  cannot re-read blob for integrity tests\n");
        cmdi_ruleset_free(rs);
        return 1;
    }
    unsigned char *mut = (unsigned char *)malloc(blob_len + 1);
    char *payload = (char *)malloc(SELFTEST_PAYLOAD);
    char *line = (char *)malloc(SELFTEST_LINE);
    if (!mut || !payload || !line) {
        printf("FAIL  out of memory\n");
        free(mut); free(payload); free(line); free(blob);
        cmdi_ruleset_free(rs);
        return 1;
    }

    const char *spec_path = selftest_spec_path(blob_path);
    FILE *sf = fopen(spec_path, "r");
    if (!sf) {
        printf("FAIL  cannot open selftest case file %s (set CMDI_SELFTEST_TSV or keep it beside the blob)\n",
               spec_path);
        free(mut); free(payload); free(line); free(blob);
        cmdi_ruleset_free(rs);
        return 1;
    }
    printf("selftest cases: %s\n", spec_path);

    int lineno = 0;
    while (fgets(line, SELFTEST_LINE, sf)) {
        lineno++;
        selftest_line(rs, blob, blob_len, mut, payload, line, lineno, &fails, &n_eval, &n_blob);
    }
    fclose(sf);
    if (n_eval == 0) { printf("FAIL  no eval cases in %s\n", spec_path); fails++; }
    if (n_blob == 0) { printf("FAIL  no blob cases in %s\n", spec_path); fails++; }

    free(line); free(payload); free(mut); free(blob);
    cmdi_ruleset_free(rs);
    printf("cases: eval=%d blob=%d\n", n_eval, n_blob);
    printf("selftest: %s (%d failure%s)\n", fails ? "FAILED" : "OK", fails, fails == 1 ? "" : "s");
    return fails ? 1 : 0;
}

/* ==================== 模式：规则集信息 ==================== */
static int run_info(const char *blob_path) {
    cmdi_ruleset_t *rs = load_rules(blob_path);
    if (!rs) return 1;
    cmdi_minfo_t mi;
    if (cmdi_ruleset_info(rs, &mi) != 0) { cmdi_ruleset_free(rs); return 1; }
    printf("blob=%s\n", blob_path);
    printf("format_version=%u rules=%u slots=%u (load=%.3f)\n",
           mi.format_version, mi.rule_count, mi.slot_count,
           (double)mi.rule_count / (double)mi.slot_count);
    printf("blob_size=%u bytes (%.2f KiB) checksum=0x%08x\n",
           mi.blob_size, mi.blob_size / 1024.0, mi.checksum);
    printf("layout: header=308B slot_table=%uB string_pool=%uB pad=%uB\n",
           mi.slot_count * 16u, mi.pool_size,
           mi.blob_size - 312u - mi.slot_count * 16u - mi.pool_size);
    cmdi_ruleset_free(rs);
    return 0;
}

/* ==================== 模式：单条 / 批量 / 基准 / 模糊 ==================== */
static int run_single(const char *blob_path, const char *arg) {
    cmdi_ruleset_t *rs = load_rules(blob_path);
    if (!rs) return 1;
    char buf[32768];
    int n = decode_escapes(arg, buf, sizeof buf);
    cmdi_result_t r;
    cmdi_eval(rs, buf, (size_t)n, &r);
    print_result(&r, buf);
    cmdi_ruleset_free(rs);
    return 0;
}

static int run_tsv(const char *blob_path, const char *path, int verbose) {
    cmdi_ruleset_t *rs = load_rules(blob_path);
    if (!rs) return 1;
    FILE *fp = fopen(path, "r");
    if (!fp) { perror("fopen"); cmdi_ruleset_free(rs); return 1; }
    char *line = (char *)malloc(65536);
    char *payload = (char *)malloc(32768);
    if (!line || !payload) { free(line); free(payload); fclose(fp); cmdi_ruleset_free(rs); return 1; }
    while (fgets(line, 65536, fp)) {
        strip_eol(line);
        if (line[0] == '#' || line[0] == 0) continue;
        char *f[3];
        if (!split_tsv3(line, f)) continue;
        const char *label = f[0], *tech = f[1], *raw = f[2];
        int n = decode_escapes(raw, payload, 32768);
        cmdi_result_t r;
        cmdi_eval(rs, payload, (size_t)n, &r);
        if (verbose) print_result(&r, payload);
        else printf("%s\t%s\t%u\t%s\t%s\t%s\n", label, tech, r.score,
                    cmdi_level_name(r.level), r.reason ? r.reason : "-",
                    r.matched_cmd[0] ? r.matched_cmd : "-");
    }
    free(line); free(payload);
    fclose(fp);
    cmdi_ruleset_free(rs);
    return 0;
}

static int run_bench(const char *blob_path, const char *path, long iters) {
    cmdi_ruleset_t *rs = load_rules(blob_path);
    if (!rs) return 1;

    FILE *fp = fopen(path, "r");
    if (!fp) { perror("fopen"); cmdi_ruleset_free(rs); return 1; }
    char **bufs = NULL; int *lens = NULL; size_t cnt = 0, cap = 0;
    char *line = (char *)malloc(65536);
    while (fgets(line, 65536, fp)) {
        strip_eol(line);
        if (line[0] == '#' || line[0] == 0) continue;
        char *f[3];
        if (!split_tsv3(line, f)) continue;
        if (cnt == cap) {
            cap = cap ? cap * 2 : 256;
            bufs = (char **)realloc(bufs, cap * sizeof *bufs);
            lens = (int *)realloc(lens, cap * sizeof *lens);
        }
        bufs[cnt] = (char *)malloc(32768);
        lens[cnt] = decode_escapes(f[2], bufs[cnt], 32768);
        cnt++;
    }
    free(line); fclose(fp);
    if (!cnt) { free(bufs); free(lens); cmdi_ruleset_free(rs); return 1; }

    uint64_t sink = 0;
    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    for (long it = 0; it < iters; it++) {
        size_t k = (size_t)it % cnt;
        cmdi_result_t r;
        cmdi_eval(rs, bufs[k], (size_t)lens[k], &r);
        sink += r.score;
    }
    clock_gettime(CLOCK_MONOTONIC, &b);
    double ns = ((double)(b.tv_sec - a.tv_sec) * 1e9 + (double)(b.tv_nsec - a.tv_nsec));
    printf("payloads=%zu iters=%ld total=%.3f ms  avg=%.1f ns/eval  sink=%llu\n",
           cnt, iters, ns / 1e6, ns / (double)iters, (unsigned long long)sink);
    for (size_t i = 0; i < cnt; i++) free(bufs[i]);
    free(bufs); free(lens);
    cmdi_ruleset_free(rs);
    return 0;
}

static uint64_t rng_state = 0x9E3779B97F4A7C15ULL;
static uint64_t xorshift64(void) {
    uint64_t x = rng_state;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    return rng_state = x;
}

static int run_fuzz(const char *blob_path, long iters) {
    static const char ALPHA[] = "abcdehiklmnorstuvwxyzABC0123 ;|&$()`'\"\\<>\t\n{}[]*?=:/.-_%^@!+";
    cmdi_ruleset_t *rs = load_rules(blob_path);
    if (!rs) return 1;
    uint64_t sink = 0;
    unsigned char blobbuf[512];
    for (long it = 0; it < iters; it++) {
        size_t n = (size_t)(xorshift64() % 400);
        char buf[1024];
        for (size_t i = 0; i < n; i++) buf[i] = ALPHA[xorshift64() % (sizeof(ALPHA) - 1)];
        cmdi_result_t r;
        cmdi_eval(rs, buf, n, &r);
        sink += r.score;
        if ((it & 7) == 0) { /* 规则包加载器负向模糊：随机字节必须安全拒绝或加载后释放 */
            size_t bl = (size_t)(xorshift64() % sizeof(blobbuf));
            for (size_t i = 0; i < bl; i++) blobbuf[i] = (unsigned char)xorshift64();
            cmdi_ruleset_t *bad = NULL;
            if (cmdi_ruleset_load_memory(blobbuf, bl, &bad) == CMDI_OK) {
                cmdi_result_t r2;
                cmdi_eval(bad, buf, n, &r2);
                sink += r2.score;
                cmdi_ruleset_free(bad);
            }
        }
    }
    printf("fuzz iters=%ld ok sink=%llu\n", iters, (unsigned long long)sink);
    cmdi_ruleset_free(rs);
    return 0;
}

/* ==================== 模式：HTTP 请求检测（原始 HTTP/1.x 报文） ==================== */
static int run_http(const char *blob_path, const char *path) {
    cmdi_ruleset_t *rs = load_rules(blob_path);
    if (!rs) return 1;
    size_t len = 0;
    unsigned char *req = read_whole_file(path, &len);
    if (!req) { fprintf(stderr, "read %s failed\n", path); cmdi_ruleset_free(rs); return 1; }
    cmdi_http_opts_t o;
    cmdi_http_opts_default(&o);
    cmdi_http_result_t r;
    cmdi_status_t st = cmdi_http_inspect(rs, (const char *)req, len, &o, &r);
    if (st != CMDI_OK) {
        fprintf(stderr, "http inspect %s failed: %s\n", path, cmdi_status_str(st));
        free(req); cmdi_ruleset_free(rs); return 1;
    }
    printf("http score=%u level=%s blocked=%u warned=%u params=%u scanned=%u warn=%u block=%u "
           "src=%s param=%s reason=%s cmd=%s obf=0x%02x syn=0x%04x trunc=0x%02x layers=%u\n",
           r.score, cmdi_level_name(r.level), r.blocked, r.warned, r.params_total, r.params_scanned,
           r.hits_warn, r.hits_block, cmdi_http_src_name(r.top_source),
           r.top_param[0] ? r.top_param : "-", r.top_reason ? r.top_reason : "-",
           r.top_cmd[0] ? r.top_cmd : "-", r.top_obfusc, r.top_syntax, r.truncated,
           r.decode_layers_used);
    free(req);
    cmdi_ruleset_free(rs);
    return 0;
}

static int run_fuzz_http(const char *blob_path, long iters) {
    static const char ALPHA[] = "abcdehiklmnorstuvwxyzAC0123 ;|&$()`'\"\\<>\t\n{}[]*?=:/.-_%^@!+";
    static const char *const CTYPES[] = {
        "application/x-www-form-urlencoded", "application/json",
        "multipart/form-data; boundary=XyZ", "text/plain", ""
    };
    cmdi_ruleset_t *rs = load_rules(blob_path);
    if (!rs) return 1;
    uint64_t sink = 0;
    char buf[4096];
    for (long it = 0; it < iters; it++) {
        size_t n;
        if ((it & 3) == 0) {
            /* 纯随机字节（含 NUL/高位字节） */
            n = (size_t)(xorshift64() % 2048);
            for (size_t i = 0; i < n; i++) buf[i] = (char)(xorshift64() & 0xFF);
        } else {
            /* 结构化模板 + 随机字段 */
            size_t o = 0;
            static const char *const METHODS[] = {"GET", "POST", "PUT"};
            o += (size_t)snprintf(buf + o, sizeof buf - o, "%s /p?", METHODS[xorshift64() % 3]);
            size_t qn = (size_t)(xorshift64() % 80);
            if (o + qn + 256 < sizeof buf) {
                for (size_t i = 0; i < qn; i++) buf[o++] = ALPHA[xorshift64() % (sizeof(ALPHA) - 1)];
                if (ALPHA[xorshift64() % 16] != ';') buf[o++] = '='; /* 随机制造键值/畸形 */
            }
            o += (size_t)snprintf(buf + o, sizeof buf - o, " HTTP/1.1\r\nHost: x\r\nContent-Type: %s\r\nCookie: a=",
                                  CTYPES[xorshift64() % 5]);
            size_t cn = (size_t)(xorshift64() % 40);
            if (o + cn + 64 < sizeof buf) {
                for (size_t i = 0; i < cn; i++) buf[o++] = ALPHA[xorshift64() % (sizeof(ALPHA) - 1)];
            }
            n = o;
            if ((it & 7) == 1) {
                o += (size_t)snprintf(buf + o, sizeof buf - o, "\r\n\r\n");
                size_t bn = (size_t)(xorshift64() % 200);
                for (size_t i = 0; i < bn && o < sizeof buf - 1; i++) buf[o++] = ALPHA[xorshift64() % (sizeof(ALPHA) - 1)];
                n = o;
            }
        }
        cmdi_http_opts_t opt;
        cmdi_http_opts_default(&opt);
        opt.decode_layers = (uint8_t)(1 + (xorshift64() % 3));
        opt.inspect_headers = (uint8_t)(xorshift64() & 1);
        opt.inspect_path = (uint8_t)(xorshift64() & 1);
        cmdi_http_result_t r;
        if (cmdi_http_inspect(rs, buf, n, &opt, &r) == CMDI_OK) sink += r.score;
    }
    printf("http-fuzz iters=%ld ok sink=%llu\n", iters, (unsigned long long)sink);
    cmdi_ruleset_free(rs);
    return 0;
}

static void usage(const char *argv0) {
    fprintf(stderr,
            "usage: %s [-r <rules.blob>] <mode>\n"
            "  %s [-r blob]                     # 自测（正例 + 损坏规则包拒绝）\n"
            "  %s [-r blob] --info              # 规则集信息与 blob 统计\n"
            "  %s [-r blob] -e <payload>        # 单条评估（支持 \\n \\t \\\\ 转义）\n"
            "  %s [-r blob] -f <corpus.tsv> [-v]# 批量评估\n"
            "  %s [-r blob] -b <corpus.tsv> <N> # 延迟基准\n"
            "  %s [-r blob] --http <request>    # 原始 HTTP/1.x 请求检测\n"
            "  %s [-r blob] --fuzz <N>          # 随机输入 + 规则包加载器模糊测试\n"
            "  %s [-r blob] --fuzz-http <N>     # HTTP 上下文层模糊测试\n"
            "  %s --version                     # 版本\n"
            "规则包默认路径：$CMDI_RULES_BLOB 或 %s\n"
            "自测用例默认路径：$CMDI_SELFTEST_TSV 或规则包同目录的 selftest.tsv\n",
            argv0, argv0, argv0, argv0, argv0, argv0, argv0, argv0, argv0, argv0, DEFAULT_BLOB);
}

/* 无参数模式（--selftest / --info / --version）；未匹配返回 -1 */
static int dispatch_simple(const char *blob_path, const char *mode) {
    if (strcmp(mode, "--selftest") == 0) return run_selftest(blob_path);
    if (strcmp(mode, "--info") == 0) return run_info(blob_path);
    if (strcmp(mode, "--version") == 0) {
        printf("cmdi %s (api %u)\n", cmdi_version(), cmdi_api_version());
        return 0;
    }
    return -1;
}

/* 带参数模式（-e / -f / -b / --http / --fuzz / --fuzz-http）；未匹配或参数不足返回 -1 */
static int dispatch_arg(const char *blob_path, int argc, char **argv, int i) {
    if (i + 1 >= argc) return -1;
    const char *mode = argv[i];
    if (strcmp(mode, "-e") == 0) return run_single(blob_path, argv[i + 1]);
    if (strcmp(mode, "-f") == 0)
        return run_tsv(blob_path, argv[i + 1], i + 2 < argc && strcmp(argv[i + 2], "-v") == 0);
    if (strcmp(mode, "-b") == 0 && i + 2 < argc)
        return run_bench(blob_path, argv[i + 1], atol(argv[i + 2]));
    if (strcmp(mode, "--http") == 0) return run_http(blob_path, argv[i + 1]);
    if (strcmp(mode, "--fuzz") == 0) return run_fuzz(blob_path, atol(argv[i + 1]));
    if (strcmp(mode, "--fuzz-http") == 0) return run_fuzz_http(blob_path, atol(argv[i + 1]));
    return -1;
}

int main(int argc, char **argv) {
    const char *blob_path = default_blob_path();
    int i = 1;
    while (i + 1 < argc && strcmp(argv[i], "-r") == 0) {
        blob_path = argv[i + 1];
        i += 2;
    }
    if (i >= argc) return run_selftest(blob_path);
    int rc = dispatch_simple(blob_path, argv[i]);
    if (rc < 0) rc = dispatch_arg(blob_path, argc, argv, i);
    if (rc >= 0) return rc;
    usage(argv[0]);
    return 2;
}
