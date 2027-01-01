#define _POSIX_C_SOURCE 200809L
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "cmdi.h"

#define DEFAULT_SELFTEST "tests/selftest.tsv"
#define SELFTEST_LINE 65536
#define SELFTEST_PAYLOAD 32768

static const char *default_selftest_path(void) {
    const char *env = getenv("CMDI_SELFTEST_TSV");
    return (env && *env) ? env : DEFAULT_SELFTEST;
}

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
        if (o + 1 >= cap) break;
        out[o++] = in[i];
    }
    out[o] = '\0';
    return (int)o;
}

static size_t strip_eol(char *line) {
    size_t l = strlen(line);
    while (l && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = '\0';
    return l;
}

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

static int parse_uint_field(const char *s, int *out) {
    if (!s || !*s) return 0;
    char *end = NULL;
    long v = strtol(s, &end, 10);
    if (!end || *end != '\0' || v < 0 || v > 100000) return 0;
    *out = (int)v;
    return 1;
}

static void print_engine_stats(void) {
    cmdi_stats_t st;
    memset(&st, 0, sizeof st);
    cmdi_stats(&st);
    /* 统计输出走 stderr，保持 -f 批量 stdout 为纯 TSV 供机器消费 */
    fprintf(stderr, "engine stats: evals=%llu levels[NONE=%llu LOW=%llu MEDIUM=%llu HIGH=%llu CRIT=%llu] obfuscated=%llu\n",
           (unsigned long long)st.evals,
           (unsigned long long)st.levels[0], (unsigned long long)st.levels[1],
           (unsigned long long)st.levels[2], (unsigned long long)st.levels[3],
           (unsigned long long)st.levels[4], (unsigned long long)st.obfuscated);
}

static void print_result(const cmdi_result_t *r, const char *payload) {
    printf("[%-8s] score=%-3u obf=0x%02x syn=0x%04x cmd=%-12s reason=%-30s | %s\n",
           cmdi_level_name(r->level), r->score, r->obfusc, r->syntax,
           r->matched_cmd[0] ? r->matched_cmd : "-",
           r->reason ? r->reason : "-", payload);
}

static void selftest_eval_case(char *const f[6], char *payload, int *fails, int *n_eval) {
    int mn = 0, mx = 0;
    if (!parse_uint_field(f[3], &mn) || !parse_uint_field(f[4], &mx) || mn > mx) {
        printf("FAIL  eval[%s]: bad score range\n", f[1]);
        (*fails)++;
        return;
    }
    int plen = decode_escapes(f[2], payload, SELFTEST_PAYLOAD);
    if (plen < 0) plen = 0;
    cmdi_result_t r;
    cmdi_eval(payload, (size_t)plen, &r);
    int ok = (r.score >= (uint16_t)mn && r.score <= (uint16_t)mx);
    printf("%s  eval[%s]: score=%-3u %-8s (want %d..%d) | %s\n",
           ok ? "PASS" : "FAIL", f[1], r.score, cmdi_level_name(r.level), mn, mx, payload);
    if (!ok) (*fails)++;
    (*n_eval)++;
}

static void selftest_line(char *payload, char *line, int lineno, int *fails, int *n_eval) {
    if (lineno == 1) {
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
        selftest_eval_case(f, payload, fails, n_eval);
    } else {
        printf("FAIL  line %d: unknown kind %s\n", lineno, f[0]);
        (*fails)++;
    }
}

static int run_selftest(void) {
    int fails = 0, n_eval = 0;
    char *payload = (char *)malloc(SELFTEST_PAYLOAD);
    char *line = (char *)malloc(SELFTEST_LINE);
    if (!payload || !line) {
        printf("FAIL  out of memory\n");
        free(payload);
        free(line);
        return 1;
    }
    const char *spec_path = default_selftest_path();
    FILE *sf = fopen(spec_path, "r");
    if (!sf) {
        printf("FAIL  cannot open selftest case file %s (set CMDI_SELFTEST_TSV)\n", spec_path);
        free(payload);
        free(line);
        return 1;
    }
    printf("selftest cases: %s\n", spec_path);
    int lineno = 0;
    while (fgets(line, SELFTEST_LINE, sf)) {
        lineno++;
        selftest_line(payload, line, lineno, &fails, &n_eval);
    }
    fclose(sf);
    if (n_eval == 0) { printf("FAIL  no eval cases in %s\n", spec_path); fails++; }
    free(line);
    free(payload);
    printf("cases: eval=%d\n", n_eval);
    printf("selftest: %s (%d failure%s)\n", fails ? "FAILED" : "OK", fails, fails == 1 ? "" : "s");
    return fails ? 1 : 0;
}

static int run_info(void) {
    cmdi_minfo_t mi;
    memset(&mi, 0, sizeof mi);
    cmdi_info(&mi);
    printf("engine=%s api=%u\n", cmdi_version(), cmdi_api_version());
    printf("rules=%u disabled=%u (compiled-in; toggle via cmdi_disabled_rules in src/cmdi_rules_data.c)\n",
           mi.rule_count, mi.disabled_count);
    printf("table_size=%u bytes (%.2f KiB)\n", mi.table_size, mi.table_size / 1024.0);
    return 0;
}

static int run_single(const char *arg) {
    char buf[32768];
    int n = decode_escapes(arg, buf, sizeof buf);
    cmdi_result_t r;
    cmdi_eval(buf, (size_t)n, &r);
    print_result(&r, buf);
    return 0;
}

static int run_tsv(const char *path, int verbose) {
    FILE *fp = fopen(path, "r");
    if (!fp) { perror("fopen"); return 1; }
    char *line = (char *)malloc(65536);
    char *payload = (char *)malloc(32768);
    if (!line || !payload) { free(line); free(payload); fclose(fp); return 1; }
    while (fgets(line, 65536, fp)) {
        strip_eol(line);
        if (line[0] == '#' || line[0] == 0) continue;
        char *f[3];
        if (!split_tsv3(line, f)) continue;
        const char *label = f[0], *tech = f[1], *raw = f[2];
        int n = decode_escapes(raw, payload, 32768);
        cmdi_result_t r;
        cmdi_eval(payload, (size_t)n, &r);
        if (verbose) print_result(&r, payload);
        else printf("%s\t%s\t%u\t%s\t%s\t%s\n", label, tech, r.score,
                    cmdi_level_name(r.level), r.reason ? r.reason : "-",
                    r.matched_cmd[0] ? r.matched_cmd : "-");
    }
    free(line);
    free(payload);
    fclose(fp);
    print_engine_stats();
    return 0;
}

static char **load_bench_rows(FILE *fp, int **lens, size_t *out_cnt) {
    char **bufs = NULL;
    size_t cnt = 0, cap = 0;
    char *line = (char *)malloc(65536);
    if (!line) return NULL;
    while (fgets(line, 65536, fp)) {
        strip_eol(line);
        if (line[0] == '#' || line[0] == 0) continue;
        char *f[3];
        if (!split_tsv3(line, f)) continue;
        if (cnt == cap) {
            cap = cap ? cap * 2 : 256;
            bufs = (char **)realloc(bufs, cap * sizeof *bufs);
            *lens = (int *)realloc(*lens, cap * sizeof **lens);
        }
        bufs[cnt] = (char *)malloc(32768);
        (*lens)[cnt] = decode_escapes(f[2], bufs[cnt], 32768);
        cnt++;
    }
    free(line);
    *out_cnt = cnt;
    return bufs;
}

static int run_bench(const char *path, long iters) {
    FILE *fp = fopen(path, "r");
    if (!fp) { perror("fopen"); return 1; }
    int *lens = NULL;
    size_t cnt = 0;
    char **bufs = load_bench_rows(fp, &lens, &cnt);
    fclose(fp);
    if (!cnt) { free(bufs); free(lens); return 1; }

    uint64_t sink = 0;
    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    for (long it = 0; it < iters; it++) {
        size_t k = (size_t)it % cnt;
        cmdi_result_t r;
        cmdi_eval(bufs[k], (size_t)lens[k], &r);
        sink += r.score;
    }
    clock_gettime(CLOCK_MONOTONIC, &b);
    double ns = ((double)(b.tv_sec - a.tv_sec) * 1e9 + (double)(b.tv_nsec - a.tv_nsec));
    printf("payloads=%zu iters=%ld total=%.3f ms  avg=%.1f ns/eval  sink=%llu\n",
           cnt, iters, ns / 1e6, ns / (double)iters, (unsigned long long)sink);
    for (size_t i = 0; i < cnt; i++) free(bufs[i]);
    free(bufs);
    free(lens);
    print_engine_stats();
    return 0;
}

static uint64_t rng_state = 0x9E3779B97F4A7C15ULL;
static uint64_t xorshift64(void) {
    uint64_t x = rng_state;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    return rng_state = x;
}

static int run_fuzz(long iters) {
    static const char ALPHA[] = "abcdehiklmnorstuvwxyzABC0123 ;|&$()`'\"\\<>\t\n{}[]*?=:/.-_%^@!+";
    uint64_t sink = 0;
    for (long it = 0; it < iters; it++) {
        size_t n = (size_t)(xorshift64() % 400);
        char buf[1024];
        for (size_t i = 0; i < n; i++) buf[i] = ALPHA[xorshift64() % (sizeof(ALPHA) - 1)];
        cmdi_result_t r;
        cmdi_eval(buf, n, &r);
        sink += r.score;
    }
    printf("fuzz iters=%ld ok sink=%llu\n", iters, (unsigned long long)sink);
    print_engine_stats();
    return 0;
}

static void usage(const char *argv0) {
    fprintf(stderr,
            "usage: %s <mode>\n"
            "  %s                      # 自测（用例取自 $CMDI_SELFTEST_TSV 或 %s）\n"
            "  %s --selftest           # 同上\n"
            "  %s --info               # 引擎信息（版本/规则数/规则表大小）\n"
            "  %s -e <payload>         # 单条评估（支持 \\n \\t \\\\ 转义）\n"
            "  %s -f <corpus.tsv> [-v] # 批量评估\n"
            "  %s -b <corpus.tsv> <N>  # 延迟基准\n"
            "  %s --fuzz <N>           # 随机输入模糊测试\n"
            "  %s --version            # 版本\n",
            argv0, argv0, DEFAULT_SELFTEST, argv0, argv0, argv0, argv0, argv0, argv0, argv0);
}

static int dispatch_simple(const char *mode) {
    if (strcmp(mode, "--selftest") == 0) return run_selftest();
    if (strcmp(mode, "--info") == 0) return run_info();
    if (strcmp(mode, "--version") == 0) {
        printf("cmdi %s (api %u)\n", cmdi_version(), cmdi_api_version());
        return 0;
    }
    return -1;
}

static int dispatch_arg(int argc, char **argv, int i) {
    if (i + 1 >= argc) return -1;
    const char *mode = argv[i];
    if (strcmp(mode, "-e") == 0) return run_single(argv[i + 1]);
    if (strcmp(mode, "-f") == 0)
        return run_tsv(argv[i + 1], i + 2 < argc && strcmp(argv[i + 2], "-v") == 0);
    if (strcmp(mode, "-b") == 0 && i + 2 < argc)
        return run_bench(argv[i + 1], atol(argv[i + 2]));
    if (strcmp(mode, "--fuzz") == 0) return run_fuzz(atol(argv[i + 1]));
    return -1;
}

int main(int argc, char **argv) {
    if (argc < 2) return run_selftest();
    int rc = dispatch_simple(argv[1]);
    if (rc < 0) rc = dispatch_arg(argc, argv, 1);
    if (rc >= 0) return rc;
    usage(argv[0]);
    return 2;
}
