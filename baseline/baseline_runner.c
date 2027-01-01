/* 原始文档代码（doc_original.inc，逐字抽取）的对照运行器：只替换 main，
 * 其余 evaluate_v2 / build_demo_ruleset / 规则与参数原样保留，用于在同一语料上测 FPR/TPR 与延迟。 */
#define _POSIX_C_SOURCE 200809L
#define main doc_original_main
#include "doc_original.inc"
#undef main

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int decode_escapes(const char *in, char *out, size_t cap) {
    size_t o = 0;
    for (size_t i = 0; in[i]; i++) {
        if (in[i] == '\\' && in[i + 1]) {
            char n = in[i + 1];
            if (n == 'n') { out[o++] = '\n'; i++; continue; }
            if (n == 't') { out[o++] = '\t'; i++; continue; }
            if (n == 'r') { out[o++] = '\r'; i++; continue; }
            if (n == '\\') { out[o++] = '\\'; i++; continue; }
        }
        out[o++] = in[i];
        if (o + 1 >= cap) break;
    }
    out[o] = 0;
    return (int)o;
}

static int run_bench(const char *path, long iters) {
    FILE *fp = fopen(path, "r");
    if (!fp) { perror("fopen"); return 2; }
    char **bufs = NULL; int *lens = NULL; size_t cnt = 0, cap = 0;
    char *line = malloc(65536);
    while (fgets(line, 65536, fp)) {
        size_t l = strlen(line);
        while (l && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = 0;
        if (line[0] == '#' || line[0] == 0) continue;
        char *t1 = strchr(line, '\t'); if (!t1) continue;
        char *t2 = strchr(t1 + 1, '\t'); if (!t2) continue;
        if (cnt == cap) { cap = cap ? cap * 2 : 256; bufs = realloc(bufs, cap * sizeof *bufs); lens = realloc(lens, cap * sizeof *lens); }
        bufs[cnt] = malloc(32768);
        lens[cnt] = decode_escapes(t2 + 1, bufs[cnt], 32768);
        if (lens[cnt] > 4000) { free(bufs[cnt]); continue; } /* 超长单 Token 会触发原实现死循环 */
        cnt++;
    }
    free(line); fclose(fp);
    if (!cnt) { free(bufs); free(lens); return 2; }
    RuleSetV2 *rs = build_demo_ruleset();
    uint64_t sink = 0;
    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    for (long it = 0; it < iters; it++) {
        size_t k = (size_t)it % cnt;
        DetectResult r;
        evaluate_v2(rs, bufs[k], (size_t)lens[k], &r);
        sink += r.score;
    }
    clock_gettime(CLOCK_MONOTONIC, &b);
    double ns = ((double)(b.tv_sec - a.tv_sec) * 1e9 + (double)(b.tv_nsec - a.tv_nsec));
    printf("payloads=%zu iters=%ld total=%.3f ms  avg=%.1f ns/eval  sink=%llu\n",
           cnt, iters, ns / 1e6, ns / (double)iters, (unsigned long long)sink);
    for (size_t i = 0; i < cnt; i++) free(bufs[i]);
    free(bufs); free(lens); free(rs);
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 4 && strcmp(argv[1], "-b") == 0) return run_bench(argv[2], atol(argv[3]));
    if (argc < 2) { fprintf(stderr, "usage: %s <corpus.tsv> | -b <corpus.tsv> <N>\n", argv[0]); return 2; }
    RuleSetV2 *rs = build_demo_ruleset();
    FILE *fp = fopen(argv[1], "r");
    if (!fp) { perror("fopen"); return 2; }
    char line[16384];
    while (fgets(line, sizeof(line), fp)) {
        size_t l = strlen(line);
        while (l && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = 0;
        if (line[0] == '#' || line[0] == 0) continue;
        char *t1 = strchr(line, '\t'); if (!t1) continue;
        char *t2 = strchr(t1 + 1, '\t'); if (!t2) continue;
        const char *label = line;
        *t1 = 0;
        const char *tech = t1 + 1;
        *t2 = 0;
        const char *raw = t2 + 1;
        char payload[8192];
        int n = decode_escapes(raw, payload, sizeof(payload));
        DetectResult r;
        evaluate_v2(rs, payload, (size_t)n, &r);
        const char *lvl[] = {"NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"};
        printf("%s\t%s\t%s\t%u\t%s\t%s\n", label, tech, payload, r.score, lvl[r.level],
               r.matched_cmd[0] ? r.matched_cmd : "-");
    }
    fclose(fp);
    free(rs);
    return 0;
}
