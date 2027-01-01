/*
 * blaze_run.c — BlazeHTTP 语料运行器（Stage B1）
 *
 * 遍历语料目录下的 *.black / *.white 原始 HTTP 请求文件，调用 WAF 适配层 API cmdi_http_inspect，
 * 逐条输出 TSV（label, score, 判定, 最高分参数来源/名称/原因、截断位、耗时 ns）。
 * 只使用公共 API；不读取样本名以外的标签信息（label 仅来自文件扩展名）。
 *
 * 构建：make bench
 * 用法：build/blaze_run -r rules/cmdi_rules.blob <testcases_dir> > results/blazehttp.tsv
 */
#define _POSIX_C_SOURCE 200809L
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#include "cmdi_v2.h"
#include "cmdi_http.h"

typedef struct {
    char **paths;
    size_t n, cap;
} PathList;

static void plist_add(PathList *pl, const char *p) {
    if (pl->n == pl->cap) {
        pl->cap = pl->cap ? pl->cap * 2 : 1024;
        pl->paths = (char **)realloc(pl->paths, pl->cap * sizeof *pl->paths);
        if (!pl->paths) { perror("realloc"); exit(1); }
    }
    char *d = strdup(p);
    if (!d) { perror("strdup"); exit(1); }
    pl->paths[pl->n++] = d;
}

static int cmp_str(const void *a, const void *b) {
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

static void walk(const char *root, const char *rel, PathList *pl) {
    char dir[4096];
    if (rel[0]) snprintf(dir, sizeof dir, "%s/%s", root, rel);
    else snprintf(dir, sizeof dir, "%s", root);
    DIR *d = opendir(dir);
    if (!d) { fprintf(stderr, "opendir %s: %s\n", dir, strerror(errno)); return; }
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0) continue;
        char child[4096];
        if (rel[0]) snprintf(child, sizeof child, "%s/%s", rel, e->d_name);
        else snprintf(child, sizeof child, "%s", e->d_name);
        char full[4096];
        snprintf(full, sizeof full, "%s/%s", root, child);
        struct stat st;
        if (stat(full, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            walk(root, child, pl);
        } else if (S_ISREG(st.st_mode)) {
            const char *dot = strrchr(e->d_name, '.');
            if (dot && (strcmp(dot, ".white") == 0 || strcmp(dot, ".black") == 0))
                plist_add(pl, child);
        }
    }
    closedir(d);
}

static char *read_file(const char *path, size_t *out_len) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return NULL;
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return NULL; }
    long n = ftell(fp);
    if (n < 0 || fseek(fp, 0, SEEK_SET) != 0) { fclose(fp); return NULL; }
    char *buf = (char *)malloc((size_t)n + 1);
    if (!buf) { fclose(fp); return NULL; }
    size_t got = fread(buf, 1, (size_t)n, fp);
    fclose(fp);
    if (got != (size_t)n) { free(buf); return NULL; }
    buf[n] = '\0';
    *out_len = (size_t)n;
    return buf;
}

/* 输出字段净化：非可打印 ASCII 字节替换为 '?'（避免日志/TSV 含控制字节或非法 UTF-8） */
static const char *safe_field(const char *in, char *buf, size_t cap) {
    if (!in || cap == 0) return "-";
    size_t i = 0;
    for (; in[i] && i + 1 < cap; i++) {
        unsigned char ch = (unsigned char)in[i];
        buf[i] = (ch >= 0x20 && ch < 0x7F && ch != '\t') ? (char)ch : '?';
    }
    buf[i] = '\0';
    return i ? buf : "-";
}

static unsigned long long now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (unsigned long long)ts.tv_sec * 1000000000ull + (unsigned long long)ts.tv_nsec;
}

int main(int argc, char **argv) {
    const char *blob = "rules/cmdi_rules.blob";
    const char *dir = NULL;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-r") == 0 && i + 1 < argc) blob = argv[++i];
        else if (!dir) dir = argv[i];
    }
    if (!dir) {
        fprintf(stderr, "usage: %s [-r <rules.blob>] <blazehttp_testcases_dir>\n", argv[0]);
        return 2;
    }
    cmdi_ruleset_t *rs = NULL;
    cmdi_status_t st = cmdi_ruleset_load_file(blob, &rs);
    if (st != CMDI_OK) {
        fprintf(stderr, "load %s failed: %s\n", blob, cmdi_status_str(st));
        return 1;
    }

    PathList pl = {0};
    walk(dir, "", &pl);
    qsort(pl.paths, pl.n, sizeof pl.paths[0], cmp_str);
    fprintf(stderr, "corpus files: %zu\n", pl.n);

    cmdi_http_opts_t opts;
    cmdi_http_opts_default(&opts); /* block=60, warn=40, layers=2, headers+path on */

    FILE *out = stdout;
    fputs("label\tpath\tscore\tstatus\tsrc\tparam\treason\tcmd\ttrunc\tlayers\tns\n", out);
    size_t errs = 0;
    for (size_t i = 0; i < pl.n; i++) {
        char full[4096];
        snprintf(full, sizeof full, "%s/%s", dir, pl.paths[i]);
        size_t len = 0;
        char *buf = read_file(full, &len);
        if (!buf) { errs++; continue; }
        const char *dot = strrchr(pl.paths[i], '.');
        int label = (dot && strcmp(dot, ".black") == 0) ? 1 : 0;

        cmdi_http_result_t r;
        unsigned long long t0 = now_ns();
        cmdi_status_t rc = cmdi_http_inspect(rs, buf, len, &opts, &r);
        unsigned long long t1 = now_ns();
        if (rc != CMDI_OK) {
            errs++;
            fprintf(out, "%d\t%s\t0\t%s\t-\t-\t-\t-\t0\t0\t%llu\n",
                    label, pl.paths[i], cmdi_status_str(rc), t1 - t0);
        } else {
            char sp[160], sc[96];
            fprintf(out, "%d\t%s\t%u\tOK\t%s\t%s\t%s\t%s\t%u\t%u\t%llu\n",
                    label, pl.paths[i], r.score, cmdi_http_src_name(r.top_source),
                    safe_field(r.top_param, sp, sizeof sp),
                    r.top_reason ? r.top_reason : "-",
                    safe_field(r.top_cmd, sc, sizeof sc),
                    r.truncated, r.decode_layers_used, t1 - t0);
        }
        free(buf);
    }
    fprintf(stderr, "done files=%zu errors=%zu\n", pl.n, errs);
    for (size_t i = 0; i < pl.n; i++) free(pl.paths[i]);
    free(pl.paths);
    cmdi_ruleset_free(rs);
    return errs == 0 ? 0 : 1;
}
