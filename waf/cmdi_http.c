/*
 * waf/cmdi_http.c — WAF 框架侧 HTTP/1.x 上下文适配层（可选组件，不属于 libcmdi 引擎库）
 *
 * 职责边界：引擎库 libcmdi 只做“单条命令串”检查（cmdi_eval），不解析、不解码 HTTP。
 * 本文件属于 WAF 框架层（协议/上下文层），把引擎接入 HTTP 请求语义，编译为独立
 * libcmdi_http.a（见 include/cmdi_http.h）。上层可替换为自有 HTTP 解析器，直接调用 cmdi_eval。
 *
 * 目标：从原始 HTTP/1.x 请求中提取输入面并逐值求值：
 *   1) 从原始 HTTP/1.x 请求（含请求行/头部/已去分块的报文体）中提取输入面：
 *      path、query、application/x-www-form-urlencoded、JSON 字符串值、multipart 文本域、
 *      Cookie 值、非结构请求头（UA/Referer/X-Forwarded-For/自定义头等）；
 *   2) 每个值按策略做 1..decode_layers 层 URL 解码（JSON 先做 \uXXXX 反转义；表单/Cookie 处理 '+'）；
 *   3) 每个值单独送入 cmdi_eval，取最高分作为整条请求的判定依据，记录来源/参数名/原因；
 *   4) 热路径零 malloc（值缓冲为调用栈上的 2×4 KiB），所有长度受显式上限约束；
 *      超限时在结果 truncated 位图中如实标记，不静默丢弃语义。
 *
 * 非目标：不做 HTTP 协议终结（分块解码、压缩解码由调用方/服务层完成）、不做字符集转码、
 *         不按参数名/路径做白名单策略（策略属于 WAF 规则层）。
 */
#include "cmdi_http.h"
#include "cmdi_util.h"

#include <stdbool.h>
#include <string.h>

#define HTTP_VAL_CAP    4096u   /* 单值解码缓冲（含 NUL） */
#define HTTP_NAME_MAX   CMDI_HTTP_NAME_MAX
#define HTTP_CT_MAX     128u    /* Content-Type 保存上限 */

typedef struct {
    const cmdi_ruleset_t *rs;
    const cmdi_http_opts_t *o;   /* 已规范化（默认值已填充） */
    cmdi_http_result_t *res;
    char val[HTTP_VAL_CAP];
    char val2[HTTP_VAL_CAP];
} Inspect;

/* ==================== 基础工具（字节小工具复用 cmdi_util.h） ==================== */

static bool mem_ieq(const char *a, size_t alen, const char *lit) {
    size_t n = strlen(lit);
    return alen == n && cmdi_ci_eq(a, lit, n);
}

static bool ci_starts(const char *a, size_t alen, const char *prefix) {
    size_t n = strlen(prefix);
    return alen >= n && cmdi_ci_eq(a, prefix, n);
}

/* 在 hay[0..hlen) 中查找 needle[0..nlen)；返回偏移，未找到返回 SIZE_MAX */
static size_t find_bytes(const char *hay, size_t hlen, const char *needle, size_t nlen) {
    if (nlen == 0 || nlen > hlen) return SIZE_MAX;
    for (size_t i = 0; i + nlen <= hlen; i++) {
        if (hay[i] == needle[0] && memcmp(hay + i, needle, nlen) == 0) return i;
    }
    return SIZE_MAX;
}

/* 在 [0..hlen) 中不区分大小写查找 ASCII 子串；返回偏移或 SIZE_MAX */
static size_t find_ci(const char *hay, size_t hlen, const char *lit) {
    size_t pos = cmdi_ci_find(hay, hlen, lit, strlen(lit));
    return pos == (size_t)-1 ? SIZE_MAX : pos;
}

/* 二进制/不可解码类型：请求体跳过（压缩体由上层解码后再送入）；返回 true 表示跳过 */
static bool ct_is_binary(const char *ct, size_t ctlen) {
    static const char *const BIN[] = {
        "application/octet-stream", "application/x-protobuf", "application/protobuf",
        "application/grpc", "application/pdf", "application/zip", "application/gzip",
        "application/x-gzip", "application/wasm", "image/", "video/", "audio/", "font/",
        "application/font", "application/x-font"
    };
    for (size_t i = 0; i < sizeof BIN / sizeof BIN[0]; i++)
        if (ctlen >= strlen(BIN[i]) && ci_starts(ct, ctlen, BIN[i])) return true;
    return false;
}

/* 跳过 ASCII 空白（空格/制表/CR/LF） */
static size_t skip_ws(const char *s, size_t i, size_t n) {
    while (i < n && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) i++;
    return i;
}

/* 跳过行内水平空白（空格/制表） */
static size_t skip_blanks(const char *s, size_t i, size_t end) {
    while (i < end && (s[i] == ' ' || s[i] == '\t')) i++;
    return i;
}

/* 行内 token 结束位置（到空白或行尾） */
static size_t token_end(const char *s, size_t i, size_t end) {
    while (i < end && s[i] != ' ' && s[i] != '\t') i++;
    return i;
}

/* 无 Content-Type 或类型未识别时，按首个非空白字符嗅探 JSON 对象/数组 */
static bool json_sniff(const char *b, size_t n) {
    size_t i = skip_ws(b, 0, n);
    return i < n && (b[i] == '{' || b[i] == '[');
}

/* 未分类报文体：前 512 字节内控制字符（除 \t \n \r）占比 >2% 或有 NUL 视为二进制，跳过 */
static bool body_looks_binary(const char *b, size_t n) {
    size_t probe = n < 512 ? n : 512;
    size_t ctrl = 0;
    for (size_t i = 0; i < probe; i++) {
        unsigned char ch = (unsigned char)b[i];
        if (ch == 0) return true;
        if (ch < 0x20 && ch != '\t' && ch != '\n' && ch != '\r') ctrl++;
    }
    return probe > 0 && ctrl * 50 > probe; /* >2% */
}

/* 读取一行 [from..eol)（去掉行尾 \r），*next 指向下一行起点；返回行尾偏移 */
static size_t line_end(const char *s, size_t len, size_t from, size_t *next) {
    size_t i = from;
    while (i < len && s[i] != '\n') i++;
    size_t eol = i;
    if (eol > from && s[eol - 1] == '\r') eol--;
    *next = (i < len) ? i + 1 : i;
    return eol;
}

/* ==================== 报文头解析（适配层与参考服务共用） ==================== */

bool cmdi_http_content_length(const char *v, size_t vlen, size_t *out) {
    if (!v || !out || vlen == 0 || vlen > 18) return false;
    size_t x = 0;
    for (size_t i = 0; i < vlen; i++) {
        if (v[i] < '0' || v[i] > '9') return false;
        x = x * 10 + (size_t)(v[i] - '0');
    }
    *out = x;
    return true;
}

bool cmdi_http_head_end(const char *buf, size_t len, size_t *head_len) {
    if (!buf || !head_len || len < 2) return false;
    for (size_t i = 0; i + 1 < len; i++) {
        if (buf[i] == '\n' && buf[i + 1] == '\n') { *head_len = i + 2; return true; }
        if (buf[i] == '\r' && i + 3 < len && buf[i + 1] == '\n' &&
            buf[i + 2] == '\r' && buf[i + 3] == '\n') { *head_len = i + 4; return true; }
    }
    return false;
}

bool cmdi_http_request_line(const char *head, size_t head_len,
                            const char **method, size_t *method_len,
                            const char **target, size_t *target_len) {
    if (!head || !method || !method_len || !target || !target_len) return false;
    size_t next = 0;
    size_t end = line_end(head, head_len, 0, &next);
    size_t m1 = token_end(head, 0, end);
    if (m1 == 0 || m1 >= end) return false;
    size_t t0 = skip_blanks(head, m1, end);
    size_t t1 = token_end(head, t0, end);
    if (t1 == t0) return false;
    *method = head;
    *method_len = m1;
    *target = head + t0;
    *target_len = t1 - t0;
    return true;
}

/* 拆分一行 "Name: value"（去名尾空白与值首尾空白）；无冒号或空名返回 false */
static bool parse_header_field(const char *line, size_t llen,
                               const char **name, size_t *nlen,
                               const char **val, size_t *vlen) {
    const char *colon = (const char *)memchr(line, ':', llen);
    if (!colon) return false;
    size_t nl = (size_t)(colon - line);
    while (nl > 0 && (line[nl - 1] == ' ' || line[nl - 1] == '\t')) nl--;
    if (nl == 0) return false;
    size_t vs = (size_t)(colon - line) + 1;
    while (vs < llen && (line[vs] == ' ' || line[vs] == '\t')) vs++;
    size_t ve = llen;
    while (ve > vs && (line[ve - 1] == ' ' || line[ve - 1] == '\t')) ve--;
    if (name) *name = line;
    if (nlen) *nlen = nl;
    if (val)  *val = line + vs;
    if (vlen) *vlen = ve - vs;
    return true;
}

bool cmdi_http_header(const char *head, size_t head_len, const char *name,
                      const char **val, size_t *val_len) {
    if (!head || !name || !val || !val_len) return false;
    size_t want = strlen(name);
    if (want == 0) return false;
    size_t next = 0;
    (void)line_end(head, head_len, 0, &next); /* 跳过请求行 */
    size_t p = next;
    while (p < head_len) {
        size_t eol = line_end(head, head_len, p, &next);
        if (eol == p) break; /* 空行：头部结束 */
        const char *hn = NULL, *hv = NULL;
        size_t hnl = 0, hvl = 0;
        if (parse_header_field(head + p, eol - p, &hn, &hnl, &hv, &hvl) &&
            hnl == want && mem_ieq(hn, hnl, name)) {
            *val = hv;
            *val_len = hvl;
            return true;
        }
        p = next;
    }
    return false;
}

/* URL 解码：%XX -> 字节；plus_space 时 '+' -> ' '；非法转义原样保留；超 cap 截断并置 *trunc */
static size_t url_decode(const char *src, size_t n, char *dst, size_t cap, bool plus_space, bool *trunc) {
    size_t o = 0, i = 0;
    while (i < n) {
        unsigned char outc = (unsigned char)src[i];
        size_t adv = 1;
        if (src[i] == '%' && i + 2 < n) {
            int h = cmdi_hexval(src[i + 1]), l = cmdi_hexval(src[i + 2]);
            if (h >= 0 && l >= 0) {
                outc = (unsigned char)((h << 4) | l);
                adv = 3;
            }
        } else if (plus_space && src[i] == '+') {
            outc = ' ';
        }
        if (o + 1 >= cap) {
            *trunc = true;
            break;
        }
        dst[o++] = (char)outc;
        i += adv;
    }
    dst[o] = '\0';
    return o;
}

static bool has_percent(const char *s, size_t n) {
    for (size_t i = 0; i < n; i++)
        if (s[i] == '%' && i + 2 < n && cmdi_hexval(s[i + 1]) >= 0 && cmdi_hexval(s[i + 2]) >= 0) return true;
    return false;
}

/* 是否含字面量 \uXXXX 转义（JSON/JS 风格 Unicode 逃逸；WAF 常见绕过层） */
static bool has_u_escape(const char *s, size_t n) {
    for (size_t i = 0; i + 5 < n; i++)
        if (s[i] == '\\' && s[i + 1] == 'u' && cmdi_hexval(s[i + 2]) >= 0 && cmdi_hexval(s[i + 3]) >= 0 &&
            cmdi_hexval(s[i + 4]) >= 0 && cmdi_hexval(s[i + 5]) >= 0) return true;
    return false;
}

/* 读 4 位十六进制（i 指向首位）；成功写 *out 并返回 true */
static bool hex4_at(const char *s, size_t n, size_t i, uint32_t *out) {
    if (i + 4 > n) return false;
    int h0 = cmdi_hexval(s[i]), h1 = cmdi_hexval(s[i + 1]);
    int h2 = cmdi_hexval(s[i + 2]), h3 = cmdi_hexval(s[i + 3]);
    if (h0 < 0 || h1 < 0 || h2 < 0 || h3 < 0) return false;
    *out = (uint32_t)((h0 << 12) | (h1 << 8) | (h2 << 4) | h3);
    return true;
}

/* 码点 -> UTF-8（cp==0 记为空格，避免引入 NUL）；返回写入字节数 */
static size_t utf8_put(uint32_t cp, char u8[4]) {
    if (cp == 0) { u8[0] = ' '; return 1; }
    if (cp < 0x80u) { u8[0] = (char)cp; return 1; }
    if (cp < 0x800u) {
        u8[0] = (char)(0xC0u | (cp >> 6));
        u8[1] = (char)(0x80u | (cp & 0x3Fu));
        return 2;
    }
    if (cp < 0x10000u) {
        u8[0] = (char)(0xE0u | (cp >> 12));
        u8[1] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
        u8[2] = (char)(0x80u | (cp & 0x3Fu));
        return 3;
    }
    u8[0] = (char)(0xF0u | (cp >> 18));
    u8[1] = (char)(0x80u | ((cp >> 12) & 0x3Fu));
    u8[2] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
    u8[3] = (char)(0x80u | (cp & 0x3Fu));
    return 4;
}

/* 解析 \uXXXX（i 指向 4 位 hex 首位，支持代理对 \uD8xx\uDCxx）：
 * 成功写 u8 并返回 UTF-8 字节数，*consumed = 4 或 10；失败返回 0 */
static size_t u_escape_at(const char *s, size_t n, size_t i, char u8[4], size_t *consumed) {
    uint32_t cp = 0;
    if (!hex4_at(s, n, i, &cp)) return 0;
    size_t used = 4;
    if (cp >= 0xD800u && cp <= 0xDBFFu && i + 10 <= n && s[i + 4] == '\\' && s[i + 5] == 'u') {
        uint32_t lo = 0;
        if (hex4_at(s, n, i + 6, &lo) && lo >= 0xDC00u && lo <= 0xDFFFu) {
            cp = 0x10000u + ((cp - 0xD800u) << 10) + (lo - 0xDC00u);
            used = 10;
        }
    }
    *consumed = used;
    return utf8_put(cp, u8);
}

/* 解码 \uXXXX（基本平面 + 代理对）为 UTF-8；其它字节原样保留 */
static size_t unicode_decode(const char *src, size_t n, char *dst, size_t cap, bool *trunc) {
    size_t o = 0, i = 0;
    while (i < n) {
        if (src[i] == '\\' && i + 5 < n && src[i + 1] == 'u') {
            char u8[4];
            size_t consumed = 0;
            size_t ul = u_escape_at(src, n, i + 2, u8, &consumed);
            if (ul > 0) {
                for (size_t k = 0; k < ul; k++) {
                    if (o + 1 >= cap) { *trunc = true; break; }
                    dst[o++] = u8[k];
                }
                i += 2 + consumed;
                continue;
            }
        }
        if (o + 1 >= cap) { *trunc = true; break; }
        dst[o++] = src[i++];
    }
    dst[o] = '\0';
    return o;
}

/* ==================== 结果汇总 ==================== */

static void note_param(Inspect *c, const char *name, size_t nlen, cmdi_param_src_t src,
                       const cmdi_result_t *best, uint8_t layers) {
    cmdi_http_result_t *r = c->res;
    if (layers > r->decode_layers_used) r->decode_layers_used = layers;
    if (best->score >= c->o->warn_score) r->hits_warn++;
    if (best->score >= c->o->block_score) r->hits_block++;
    if (best->score > r->score) {
        size_t cp = nlen < (HTTP_NAME_MAX - 1) ? nlen : (HTTP_NAME_MAX - 1);
        memcpy(r->top_param, name, cp);
        r->top_param[cp] = '\0';
        r->top_source = src;
        r->score = best->score;
        r->level = best->level;
        r->top_score = best->score;
        r->top_obfusc = best->obfusc;
        r->top_syntax = best->syntax;
        r->top_reason = best->reason;
        memcpy(r->top_cmd, best->matched_cmd, sizeof r->top_cmd);
    }
}

/* 求值一个已解码文本（单层），若优于 best 则更新 best；返回是否更新 */
static bool eval_once(Inspect *c, const char *buf, size_t n, cmdi_result_t *best, bool *has_best) {
    cmdi_result_t er;
    cmdi_eval(c->rs, buf, n, &er);
    if (!*has_best || er.score > best->score) {
        *best = er;
        *has_best = true;
        return true;
    }
    return false;
}

/* ---- base64 载荷变换 ---- */
static bool b64_ch(char c) { return cmdi_b64val(c) >= 0 || c == '='; }

/* 可打印文本字节（含常见空白） */
static bool text_byte_printable(uint8_t b) {
    return (b >= 0x20 && b < 0x7F) || b == '\n' || b == '\t' || b == '\r';
}

/* base64 文本 → 字节；含非法字符或超 maxb 返回 0 */
static size_t b64_decode_bytes(const char *s, size_t n, uint8_t *bytes, size_t maxb) {
    size_t nb = 0;
    int acc = 0, bits = 0;
    for (size_t i = 0; i < n; i++) {
        int v = cmdi_b64val(s[i]);
        if (v < 0) return 0;
        acc = ((acc << 6) | v) & 0xFFFFFF;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (nb >= maxb) return 0;
            bytes[nb++] = (uint8_t)((acc >> bits) & 0xFF);
        }
    }
    return nb;
}

/* 解码结果是否至少 85% 可打印 */
static bool bytes_mostly_printable(const uint8_t *bytes, size_t nb) {
    size_t printable = 0;
    for (size_t i = 0; i < nb; i++)
        if (text_byte_printable(bytes[i])) printable++;
    return printable * 100 >= nb * 85;
}

/* 将 [s,s+n) 作为 base64（标准/URL 安全，允许无填充）解码；要求解码结果可读（>=85% 可打印），
 * 成功返回长度并写入 out（NUL 结尾），0 表示非有效载荷。 */
static size_t b64_decode_if_text(const char *s, size_t n, char *out, size_t cap) {
    if (n < 16 || n > 4096) return 0;
    size_t pad = 0;
    while (n > 0 && s[n - 1] == '=') { n--; pad++; }
    if (pad > 2 || n < 16) return 0;
    uint8_t bytes[3072];
    size_t nb = b64_decode_bytes(s, n, bytes, sizeof bytes);
    if (nb < 6 || !bytes_mostly_printable(bytes, nb)) return 0;
    size_t o = nb < cap - 1 ? nb : cap - 1;
    for (size_t i = 0; i < o; i++)
        out[i] = text_byte_printable(bytes[i]) ? (char)bytes[i] : ' ';
    out[o] = '\0';
    return o;
}

/* 扫描文本中的 base64 片段：解码后求值；解码文本可能仍含 \uXXXX 转义（JSON 内层）或
 * 再嵌套一层 base64（最多 2 层解码，覆盖 base64(JSON+\uXXXX) 与 base64(base64(payload))）。 */
static void scan_b64(Inspect *c, const char *text, size_t n, cmdi_result_t *best,
                     bool *has_best, int depth) {
    size_t i = 0;
    while (i < n) {
        while (i < n && !b64_ch(text[i])) i++;
        size_t st = i;
        while (i < n && b64_ch(text[i])) i++;
        size_t tl = i - st;
        if (tl < 16 || tl > 4096) continue;
        char dec[HTTP_VAL_CAP];
        size_t dl = b64_decode_if_text(text + st, tl, dec, sizeof dec);
        if (dl == 0) continue;
        eval_once(c, dec, dl, best, has_best);
        if (depth >= 2) continue;
        if (has_u_escape(dec, dl)) {
            char un[HTTP_VAL_CAP];
            bool t = false;
            size_t ul = unicode_decode(dec, dl, un, sizeof un, &t);
            if (ul > 0) {
                eval_once(c, un, ul, best, has_best);
                scan_b64(c, un, ul, best, has_best, depth + 1);
            }
        } else {
            scan_b64(c, dec, dl, best, has_best, depth + 1);
        }
    }
}

/* 连续 URL 解码并逐层求值：force_first=true 时首层无条件解码（表单/Cookie：'+'→' '、%XX），
 * 之后仅当文本仍含 %XX 且未达 max_layers 才继续；dst 为第一层输出缓冲（与 val/val2 交替）。
 * 返回最后一层长度并写 *last_out；*layers_done = 实际解码层数；*trunc 累积截断标记。 */
static size_t url_chain(Inspect *c, const char *cur, size_t curlen, char *dst, bool plus_space,
                        int max_layers, bool force_first, int *layers_done, bool *trunc,
                        cmdi_result_t *best, bool *has_best, const char **last_out) {
    const char *last = cur;
    size_t lastlen = curlen;
    int used = 0;
    for (int layer = 1; layer <= max_layers; layer++) {
        if (!force_first && !has_percent(cur, curlen)) break;
        force_first = false;
        bool t = false;
        lastlen = url_decode(cur, curlen, dst, HTTP_VAL_CAP, plus_space, &t);
        if (t) *trunc = true;
        eval_once(c, dst, lastlen, best, has_best);
        last = dst;
        used = layer;
        cur = dst;
        curlen = lastlen;
        dst = (dst == c->val) ? c->val2 : c->val;
    }
    *layers_done = used;
    *last_out = last;
    return lastlen;
}

/* 原文直接求值（非 url_mode），若含 %XX 追加 URL 解码链；返回最终长度并更新 *last_out */
static size_t param_plain_layer(Inspect *c, const char *raw, size_t rawlen, bool plus_space,
                                int max_layers, int pre_layers, bool *trunc_v,
                                cmdi_result_t *best, bool *has_best, uint8_t *layers,
                                const char **last_out) {
    size_t n = rawlen;
    if (n >= HTTP_VAL_CAP) { n = HTTP_VAL_CAP - 1; *trunc_v = true; }
    memcpy(c->val, raw, n);
    c->val[n] = '\0';
    eval_once(c, c->val, n, best, has_best);
    const char *last = c->val;
    size_t lastlen = n;
    if (rawlen > 0 && has_percent(c->val, n)) {
        const char *tail = NULL;
        int used = 0;
        lastlen = url_chain(c, c->val, n, c->val2, plus_space, max_layers, false, &used,
                            trunc_v, best, has_best, &tail);
        last = tail;
        uint8_t total = (uint8_t)(pre_layers + used);
        if (total > *layers) *layers = total;
    }
    *last_out = last;
    return lastlen;
}

/* Unicode 逃逸层（\uXXXX）：在已解码文本上再解一层并求值，必要时再追加一层 URL 解码 */
static void param_unicode_layer(Inspect *c, cmdi_result_t *best, bool *has_best,
                                const char **lastp, size_t *lastlenp, uint8_t *layers,
                                bool plus_space) {
    const char *last = *lastp;
    size_t lastlen = *lastlenp;
    if (!last || lastlen == 0 || !has_u_escape(last, lastlen)) return;
    cmdi_http_result_t *r = c->res;
    char *dst = (last == c->val) ? c->val2 : c->val;
    bool t = false;
    size_t ul = unicode_decode(last, lastlen, dst, HTTP_VAL_CAP, &t);
    if (t) r->truncated |= CMDI_HTTP_TRUNC_VALUE;
    eval_once(c, dst, ul, best, has_best);
    if (*layers < 255) (*layers)++;
    last = dst;
    lastlen = ul;
    if (ul > 0 && has_percent(dst, ul)) {
        char *dst2 = (dst == c->val) ? c->val2 : c->val;
        bool t2 = false;
        size_t dl = url_decode(dst, ul, dst2, HTTP_VAL_CAP, plus_space, &t2);
        if (t2) r->truncated |= CMDI_HTTP_TRUNC_VALUE;
        eval_once(c, dst2, dl, best, has_best);
        last = dst2;
        lastlen = dl;
    }
    *lastp = last;
    *lastlenp = lastlen;
}

/*
 * 统一参数求值入口：raw[0..rawlen) 为原始值（不要求 NUL 结尾）。
 *   url_mode=true ：先做 URL 解码再求值（最多 decode_layers 层；表单/Cookie 含 '+'→' '）；
 *                   false：原文直接求值，若含 %XX 再追加 URL 解码层。
 *   pre_layers：调用方已做的预处理层数（JSON 反转义记 1）。
 */
static void eval_param(Inspect *c, const char *name, size_t nlen, cmdi_param_src_t src,
                       const char *raw, size_t rawlen, bool url_mode, bool plus_space, uint8_t pre_layers) {
    cmdi_http_result_t *r = c->res;
    r->params_total++;
    if (r->params_scanned >= c->o->max_params) {
        r->truncated |= CMDI_HTTP_TRUNC_PARAMS;
        return;
    }
    r->params_scanned++;

    cmdi_result_t best;
    memset(&best, 0, sizeof best);
    bool has_best = false;
    bool trunc_v = false;
    uint8_t layers = (uint8_t)(pre_layers ? pre_layers : 1);
    const char *last = NULL;
    size_t lastlen = 0;
    int max_layers = (int)c->o->decode_layers;

    if (url_mode && rawlen > 0) {
        int used = 0;
        lastlen = url_chain(c, raw, rawlen, c->val, plus_space, max_layers, true, &used,
                            &trunc_v, &best, &has_best, &last);
        layers = (uint8_t)used;
    } else {
        lastlen = param_plain_layer(c, raw, rawlen, plus_space, max_layers, pre_layers,
                                    &trunc_v, &best, &has_best, &layers, &last);
    }

    /* Unicode 逃逸层（\uXXXX）：在已解码文本上再解一层并求值 */
    param_unicode_layer(c, &best, &has_best, &last, &lastlen, &layers, plus_space);

    /* Base64 载荷层：文本中的 base64 片段（含嵌套 / JSON \uXXXX 内层）解码后递归求值 */
    if (last && lastlen > 0) scan_b64(c, last, lastlen, &best, &has_best, 0);
    if (trunc_v) r->truncated |= CMDI_HTTP_TRUNC_VALUE;
    note_param(c, name, nlen, src, &best, layers);
}

/* ==================== 各输入面解析 ==================== */

/* 键值对：query/form 按 '&' 分段，Cookie 按 ';' 分段并去首尾空白；无 '=' 的裸键跳过 */
static void parse_kv(Inspect *c, const char *s, size_t n, cmdi_param_src_t src,
                     char sep, bool trim, bool plus_space) {
    size_t i = 0;
    while (i < n) {
        size_t j = i;
        while (j < n && s[j] != sep) j++;
        size_t a = i, b = j;
        if (trim) {
            while (a < b && (s[a] == ' ' || s[a] == '\t')) a++;
            while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t')) b--;
        }
        if (b > a) {
            const char *seg = s + a;
            size_t seglen = b - a;
            const char *eq = (const char *)memchr(seg, '=', seglen);
            if (eq) {
                size_t nlen = (size_t)(eq - seg);
                eval_param(c, seg, nlen, src, eq + 1, seglen - nlen - 1, true, plus_space, 0);
            }
        }
        i = j + 1;
    }
}

static bool gql_kw_boundary(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '(' || c == '{';
}

static bool gql_kw_at(const char *s, size_t n, size_t i, const char *kw) {
    size_t kl = strlen(kw);
    if (i + kl > n || memcmp(s + i, kw, kl) != 0) return false;
    return i + kl == n || gql_kw_boundary(s[i + kl]);
}

/* 值是否为 GraphQL 操作文档（query/mutation/subscription/fragment 开头且含选择集 '{'）。
 * 这类文档是 GraphQL 查询语言，不是 shell 命令面；仅对字段名为 query 的值启用该跳过策略。 */
static bool looks_like_graphql_doc(const char *s, size_t n) {
    static const char *const KW[] = {"query", "mutation", "subscription", "fragment"};
    size_t i = skip_ws(s, 0, n);
    bool kw = false;
    for (size_t k = 0; k < sizeof KW / sizeof KW[0]; k++)
        if (gql_kw_at(s, n, i, KW[k])) { kw = true; break; }
    if (!kw) return false;
    size_t lim = n < 512 ? n : 512;
    for (size_t k = i; k < lim; k++)
        if (s[k] == '{') return true;
    return false;
}

/* JSON 单字符转义映射；'u' 返回 0（由调用方走 \uXXXX 分支），未知转义原样返回 */
static char json_esc_byte(char e) {
    switch (e) {
        case '"': case '\\': case '/': return e;
        case 'b': return '\b';
        case 'f': return '\f';
        case 'n': return '\n';
        case 'r': return '\r';
        case 't': return '\t';
        case 'u': return 0;
        default: return e;
    }
}

static void json_out_put(Inspect *c, char ch, size_t *outlen, bool *trunc) {
    if (*outlen + 1 >= HTTP_VAL_CAP) { *trunc = true; return; }
    c->val2[(*outlen)++] = ch;
}

/* 解析 \uXXXX 并写入 val2；成功返回 true（*ip 前移到转义之后） */
static bool json_u_escape(Inspect *c, const char *s, size_t n, size_t *ip,
                          size_t *outlen, bool *trunc) {
    char u8[4];
    size_t consumed = 0;
    size_t ul = u_escape_at(s, n, *ip, u8, &consumed);
    if (ul == 0) return false;
    *ip += consumed;
    for (size_t k = 0; k < ul; k++) json_out_put(c, u8[k], outlen, trunc);
    return true;
}

/* 反转义一个 JSON 字符串到 c->val2；i 指向起始引号之后。
 * 遇到闭合引号返回 true 并回写位置、输出长度与截断标记；未闭合返回 false。 */
static bool json_read_string(Inspect *c, const char *s, size_t n, size_t *ip,
                             size_t *olenp, bool *truncp) {
    size_t i = *ip, outlen = 0;
    bool trunc = false;
    while (i < n) {
        char sc = s[i];
        if (sc == '\\' && i + 1 < n) {
            char e = s[i + 1];
            i += 2;
            if (e == 'u' && json_u_escape(c, s, n, &i, &outlen, &trunc)) continue;
            char emit = json_esc_byte(e);
            if (emit) json_out_put(c, emit, &outlen, &trunc);
            continue;
        }
        if (sc == '"') {
            i++;
            c->val2[outlen] = '\0';
            *ip = i;
            *olenp = outlen;
            *truncp = trunc;
            return true;
        }
        json_out_put(c, sc, &outlen, &trunc);
        i++;
    }
    return false;
}

/* 单个 JSON 字符串值：键值配对时以键名为参数名送检（query 字段跳过 GraphQL 文档） */
static void parse_json_value(Inspect *c, const char *name, size_t namelen, bool *last_was_key,
                             const char *val, size_t vlen) {
    if (namelen > 0 && *last_was_key) {
        if (namelen == 5 && mem_ieq(name, namelen, "query") &&
            looks_like_graphql_doc(val, vlen)) {
            /* GraphQL 查询文档：记一次空扫描（0 分），不把字段名当作 shell 命令 */
            eval_param(c, name, namelen, CMDI_SRC_JSON, "", 0, false, false, 1);
        } else {
            eval_param(c, name, namelen, CMDI_SRC_JSON, val, vlen, false, false, 1);
        }
        *last_was_key = false;
        return;
    }
    eval_param(c, "json", 4, CMDI_SRC_JSON, val, vlen, false, false, 1);
}

/* JSON：提取所有字符串值（键名仅作为参数名，不单独送检），反斜杠转义解码，\uXXXX -> UTF-8 */
static void parse_json(Inspect *c, const char *s, size_t n) {
    char name[HTTP_NAME_MAX];
    size_t namelen = 0;
    bool last_was_key = false;
    size_t i = 0;
    while (i < n) {
        if (s[i] != '"') { i++; continue; }
        i++; /* 跳过起始引号 */
        size_t outlen = 0;
        bool trunc = false;
        if (!json_read_string(c, s, n, &i, &outlen, &trunc)) break;
        /* 判断是键还是值：值后面（跳过空白）是 ',' '}' ']' 或结束；键后面是 ':' */
        size_t k = skip_ws(s, i, n);
        if (k < n && s[k] == ':') {
            /* 键名：只记录名字 */
            size_t cp = outlen < HTTP_NAME_MAX - 1 ? outlen : HTTP_NAME_MAX - 1;
            memcpy(name, c->val2, cp);
            name[cp] = '\0';
            namelen = cp;
            last_was_key = true;
            i = k + 1;
            continue;
        }
        /* 字符串值：送入引擎（预处理层=1 表示已反转义；后续若还有 %XX 可再加 URL 解码层） */
        if (trunc) c->res->truncated |= CMDI_HTTP_TRUNC_VALUE;
        parse_json_value(c, name, namelen, &last_was_key, c->val2, outlen);
        namelen = 0;
    }
}

/* 从 Content-Type 中提取 boundary 并构造 "--boundary" 分隔符 */
static bool mp_make_delim(const char *ct, size_t ctlen, char *delim, size_t *dlenp) {
    size_t bpos = find_ci(ct, ctlen, "boundary=");
    if (bpos == SIZE_MAX) return false;
    size_t bstart = bpos + 9;
    if (bstart >= ctlen) return false;
    size_t bend = bstart;
    while (bend < ctlen && ct[bend] != ';' && ct[bend] != ' ' && ct[bend] != '\t') bend++;
    if (bend <= bstart) return false;
    if (ct[bstart] == '"' && bend > bstart + 1 && ct[bend - 1] == '"') {
        bstart++;
        bend--;
    }
    size_t blen = bend - bstart;
    if (blen == 0 || blen > 70) return false;
    delim[0] = '-';
    delim[1] = '-';
    memcpy(delim + 2, ct + bstart, blen);
    *dlenp = blen + 2;
    return true;
}

static bool mp_boundary_end(const char *body, size_t blen, size_t p) {
    return p + 2 <= blen && body[p] == '-' && body[p + 1] == '-';
}

/* 定位分片：跳过边界后的换行并探测分片头结束；失败返回 false（含结束边界） */
static bool mp_locate_part(const char *body, size_t blen, size_t pos, size_t dlen,
                           size_t *pp, size_t *hbodyp, size_t *hendp) {
    size_t p = pos + dlen;
    if (mp_boundary_end(body, blen, p)) return false; /* 结束边界 */
    if (p + 2 <= blen && body[p] == '\r' && body[p + 1] == '\n') p += 2;
    else if (p < blen && body[p] == '\n') p += 1;
    else return false;
    /* 分片头部结束（复用公共头部结束探测） */
    size_t hlen = 0;
    if (!cmdi_http_head_end(body + p, blen - p, &hlen) || hlen < 2) return false;
    size_t hbody = p + hlen;
    size_t hend = (hlen >= 4 && body[hbody - 4] == '\r' && body[hbody - 3] == '\n')
                      ? hbody - 4 : hbody - 2;
    *pp = p;
    *hbodyp = hbody;
    *hendp = hend;
    return true;
}

/* 下一个“前导换行 + 边界”的绝对偏移；未找到返回 SIZE_MAX */
static size_t mp_next_boundary(const char *body, size_t blen, size_t hbody,
                               const char *delim, size_t dlen) {
    size_t next = find_bytes(body + hbody, blen - hbody, delim, dlen);
    while (next != SIZE_MAX) {
        size_t abs = hbody + next;
        char prev = abs > hbody ? body[abs - 1] : 0;
        if (prev == '\n') return abs;
        next = find_bytes(body + abs + 1, blen - abs - 1, delim, dlen);
        if (next != SIZE_MAX) next += abs + 1 - hbody;
    }
    return SIZE_MAX;
}

static size_t mp_part_name(const char *ph, size_t phlen, char *name) {
    size_t np = find_ci(ph, phlen, "name=\"");
    if (np == SIZE_MAX) {
        memcpy(name, "part", 4);
        name[4] = '\0';
        return 4;
    }
    size_t ns = np + 6;
    size_t ne = ns;
    while (ne < phlen && ph[ne] != '"') ne++;
    size_t namelen = ne - ns;
    if (namelen >= HTTP_NAME_MAX) namelen = HTTP_NAME_MAX - 1;
    memcpy(name, ph + ns, namelen);
    name[namelen] = '\0';
    return namelen;
}

/* 处理一个 multipart 分片：提取文本域并求值；返回下一个边界搜索位置（SIZE_MAX 表示结束） */
static size_t mp_one_part(Inspect *c, const char *body, size_t blen, size_t start,
                          const char *delim, size_t dlen) {
    size_t p = 0, hbody = 0, hend = 0;
    if (!mp_locate_part(body, blen, start, dlen, &p, &hbody, &hend)) return SIZE_MAX;
    size_t next = mp_next_boundary(body, blen, hbody, delim, dlen);
    if (next == SIZE_MAX) return SIZE_MAX;
    size_t cend = next;
    while (cend > hbody && (body[cend - 1] == '\n' || body[cend - 1] == '\r')) cend--;

    const char *ph = body + p;
    size_t phlen = hend - p;
    char name[HTTP_NAME_MAX];
    size_t namelen = mp_part_name(ph, phlen, name);

    bool skip = (find_ci(ph, phlen, "content-type: image/") != SIZE_MAX ||
                 find_ci(ph, phlen, "content-type: application/octet-stream") != SIZE_MAX);
    if (!skip && cend > hbody)
        eval_param(c, name, namelen, CMDI_SRC_MULTIPART, body + hbody, cend - hbody, true, true, 0);

    size_t pos = cend + 1;
    if (pos >= blen) return SIZE_MAX;
    size_t again = find_bytes(body + pos, blen - pos, delim, dlen);
    return (again == SIZE_MAX) ? SIZE_MAX : pos + again;
}

/* multipart/form-data：提取各文本域内容；二进制（image/、octet-stream）跳过求值 */
static void parse_multipart(Inspect *c, const char *ct, size_t ctlen, const char *body, size_t blen) {
    char delim[80];
    size_t dlen = 0;
    if (!mp_make_delim(ct, ctlen, delim, &dlen)) return;
    size_t pos = find_bytes(body, blen, delim, dlen);
    while (pos != SIZE_MAX)
        pos = mp_one_part(c, body, blen, pos, delim, dlen);
}

/* 结构头/框架头：不送检（值由 HTTP 语义固定，非用户可控输入面） */
static bool skip_header(const char *name, size_t nlen) {
    static const char *const SKIP[] = {
        "host", "content-length", "transfer-encoding", "connection", "content-type",
        "expect", "accept", "accept-encoding", "accept-language", "cache-control",
        "pragma", "te", "upgrade", "upgrade-insecure-requests", "keep-alive",
        "proxy-connection", "cookie", "if-none-match", "if-modified-since", "range",
        "if-range", "accept-charset", "accept-datetime", "content-encoding",
        "content-language", "content-location", "max-forwards", "via", "warning",
        "date", "dnt", "early-data", "priority", "save-data"
    };
    for (size_t i = 0; i < sizeof SKIP / sizeof SKIP[0]; i++)
        if (mem_ieq(name, nlen, SKIP[i])) return true;
    if (nlen >= 10 && (ci_starts(name, nlen, "sec-fetch-") || ci_starts(name, nlen, "sec-ch-ua-"))) return true;
    return false;
}

/* ==================== 选项与公共入口 ==================== */

void cmdi_http_opts_default(cmdi_http_opts_t *opts) {
    if (!opts) return;
    memset(opts, 0, sizeof *opts);
    opts->max_body = CMDI_HTTP_BODY_MAX_DEF;
    opts->max_params = CMDI_HTTP_PARAMS_MAX_DEF;
    opts->warn_score = 40;
    opts->block_score = 60;
    opts->decode_layers = CMDI_HTTP_DECODE_LAYERS_DEF;
    opts->inspect_headers = 1;
    opts->inspect_path = 1;
}

static const char *const SRC_NAMES[] = {"path", "query", "form", "json", "multipart", "cookie", "header", "body"};

const char *cmdi_http_src_name(cmdi_param_src_t src) {
    unsigned v = (unsigned)src;
    return (v < sizeof SRC_NAMES / sizeof SRC_NAMES[0]) ? SRC_NAMES[v] : "?";
}

/* 请求元信息（头部解析产物） */
typedef struct {
    char        ct[HTTP_CT_MAX];
    size_t      ct_len;
    size_t      content_length;
    bool        has_cl;
    const char *cookie;
    size_t      cookie_len;
    bool        body_follows;
    bool        body_encoded;   /* Content-Encoding 非 identity：压缩体不在此层解码 */
} ReqMeta;

/* 规范化选项：零值填充默认并夹紧范围 */
static void http_opts_norm(const cmdi_http_opts_t *opts_in, cmdi_http_opts_t *def,
                           cmdi_http_opts_t *o) {
    cmdi_http_opts_default(def);
    const cmdi_http_opts_t *opts = opts_in ? opts_in : def;
    *o = *opts;
    if (o->max_body == 0) o->max_body = CMDI_HTTP_BODY_MAX_DEF;
    if (o->max_params == 0) o->max_params = CMDI_HTTP_PARAMS_MAX_DEF;
    if (o->warn_score == 0) o->warn_score = 40;
    if (o->block_score == 0) o->block_score = 60;
    if (o->decode_layers == 0) o->decode_layers = CMDI_HTTP_DECODE_LAYERS_DEF;
    if (o->decode_layers > 3) o->decode_layers = 3;
    if (o->block_score < o->warn_score) o->block_score = o->warn_score;
    o->inspect_headers = o->inspect_headers ? 1 : 0;
    o->inspect_path = o->inspect_path ? 1 : 0;
}

/* 解析请求行 METHOD SP request-target SP HTTP/1.x，并校验版本前缀 */
static bool http_parse_request_line(const char *req, size_t len, const char **targetp,
                                    size_t *target_lenp, size_t *posp) {
    size_t pos = 0;
    size_t rl_end = line_end(req, len, 0, &pos);
    if (rl_end == 0) return false;
    const char *method = NULL, *target = NULL;
    size_t method_len = 0, target_len = 0;
    if (!cmdi_http_request_line(req, rl_end, &method, &method_len, &target, &target_len))
        return false;
    (void)method; (void)method_len;
    size_t i = (size_t)(target - req) + target_len;
    while (i < rl_end && (req[i] == ' ' || req[i] == '\t')) i++;
    if (i + 5 > rl_end || memcmp(req + i, "HTTP/", 5) != 0) return false;
    *targetp = target;
    *target_lenp = target_len;
    *posp = pos;
    return true;
}

/* 解析单个头部行：提取 Content-Type / Content-Length / Cookie / Content-Encoding，其余按需送检 */
static void http_header_line(Inspect *c, const char *line, size_t llen, ReqMeta *m) {
    const char *hn = NULL, *val = NULL;
    size_t nlen = 0, vlen = 0;
    if (!parse_header_field(line, llen, &hn, &nlen, &val, &vlen)) {
        c->res->truncated |= CMDI_HTTP_SKIP_MALFORMED;
    } else if (mem_ieq(hn, nlen, "content-length")) {
        size_t v = 0;
        if (cmdi_http_content_length(val, vlen, &v)) { m->content_length = v; m->has_cl = true; }
    } else if (mem_ieq(hn, nlen, "content-type")) {
        size_t cp = vlen < HTTP_CT_MAX - 1 ? vlen : HTTP_CT_MAX - 1;
        memcpy(m->ct, val, cp);
        m->ct[cp] = '\0';
        m->ct_len = cp;
    } else if (mem_ieq(hn, nlen, "cookie")) {
        m->cookie = val;
        m->cookie_len = vlen;
    } else if (mem_ieq(hn, nlen, "content-encoding")) {
        if (vlen > 0 && !mem_ieq(val, vlen, "identity")) m->body_encoded = true;
    } else if (c->o->inspect_headers && nlen < 64 && !skip_header(hn, nlen)) {
        eval_param(c, hn, nlen, CMDI_SRC_HEADER, val, vlen, true, false, 0);
    }
}

/* 扫描头部直到空行；返回报文体起始偏移 */
static size_t http_scan_headers(Inspect *c, const char *req, size_t len, size_t p, ReqMeta *m) {
    while (p < len) {
        size_t next = 0;
        size_t eol = line_end(req, len, p, &next);
        if (eol == p) { /* 空行：头部结束 */
            m->body_follows = true;
            return next;
        }
        http_header_line(c, req + p, eol - p, m);
        p = next;
    }
    return p;
}

/* 目标串：取路径与查询串（剥离绝对 URI 的 scheme://host 前缀） */
static void http_scan_target(Inspect *c, const char *tgt, size_t tlen) {
    if (tlen >= 7 && (cmdi_ci_eq(tgt, "http://", 7) || (tlen >= 8 && cmdi_ci_eq(tgt, "https://", 8)))) {
        size_t skip = tgt[4] == 's' ? 8 : 7;
        while (skip < tlen && tgt[skip] != '/') skip++;
        tgt += skip;
        tlen -= skip;
    }
    const char *q = (const char *)memchr(tgt, '?', tlen);
    size_t path_len = q ? (size_t)(q - tgt) : tlen;
    if (c->o->inspect_path && path_len > 0)
        eval_param(c, "path", 4, CMDI_SRC_PATH, tgt, path_len, true, false, 0);
    if (q) parse_kv(c, q + 1, tlen - path_len - 1, CMDI_SRC_QUERY, '&', false, true);
}

/* 报文体按 Content-Type 分派解析 */
static void http_scan_body(Inspect *c, const char *body, size_t body_len, const ReqMeta *m) {
    bool has_ct = m->ct_len > 0;
    if (has_ct && find_ci(m->ct, m->ct_len, "application/x-www-form-urlencoded") != SIZE_MAX) {
        parse_kv(c, body, body_len, CMDI_SRC_FORM, '&', false, true);
    } else if (has_ct && find_ci(m->ct, m->ct_len, "multipart/form-data") != SIZE_MAX) {
        parse_multipart(c, m->ct, m->ct_len, body, body_len);
    } else if ((has_ct && find_ci(m->ct, m->ct_len, "json") != SIZE_MAX) ||
               ((!has_ct || !ct_is_binary(m->ct, m->ct_len)) && json_sniff(body, body_len))) {
        parse_json(c, body, body_len);
    } else if (!body_looks_binary(body, body_len)) {
        eval_param(c, "body", 4, CMDI_SRC_BODY, body, body_len, false, false, 0);
    }
}

/* 报文体阶段：Content-Length 裁剪、上限截断、压缩/二进制跳过 */
static void http_scan_body_inspect(Inspect *c, const char *body, size_t avail, const ReqMeta *m) {
    size_t body_len = avail;
    if (m->has_cl) {
        if (m->content_length < body_len) body_len = m->content_length;
        else if (m->content_length > body_len) c->res->truncated |= CMDI_HTTP_SKIP_MALFORMED;
    }
    if (body_len > c->o->max_body) {
        body_len = c->o->max_body;
        c->res->truncated |= CMDI_HTTP_TRUNC_BODY;
    }
    if (body_len == 0) return;
    if (m->body_encoded) {
        c->res->truncated |= CMDI_HTTP_SKIP_MALFORMED; /* 压缩体未解码，本层不检查 */
        return;
    }
    if (m->ct_len > 0 && ct_is_binary(m->ct, m->ct_len)) return; /* 二进制/媒体类型：不送检 */
    http_scan_body(c, body, body_len, m);
}

cmdi_status_t cmdi_http_inspect(const cmdi_ruleset_t *rs, const char *req, size_t len,
                                const cmdi_http_opts_t *opts_in, cmdi_http_result_t *out) {
    if (!out) return CMDI_ERR_ARG;
    memset(out, 0, sizeof *out);
    out->top_source = CMDI_SRC_PATH;
    if (!rs || !req || len == 0) return CMDI_ERR_ARG;

    cmdi_http_opts_t def, o;
    http_opts_norm(opts_in, &def, &o);

    Inspect c;
    c.rs = rs;
    c.o = &o;
    c.res = out;

    /* ---- 请求行：METHOD SP request-target SP HTTP/1.x（与参考服务共用解析器） ---- */
    const char *target = NULL;
    size_t target_len = 0, pos = 0;
    if (!http_parse_request_line(req, len, &target, &target_len, &pos)) return CMDI_ERR_HTTP;

    /* ---- 头部 ---- */
    ReqMeta m;
    memset(&m, 0, sizeof m);
    pos = http_scan_headers(&c, req, len, pos, &m);

    /* ---- 目标：路径与查询串；Cookie ---- */
    http_scan_target(&c, target, target_len);
    if (m.cookie && m.cookie_len > 0)
        parse_kv(&c, m.cookie, m.cookie_len, CMDI_SRC_COOKIE, ';', true, false);

    /* ---- 报文体 ---- */
    if (m.body_follows && pos < len) http_scan_body_inspect(&c, req + pos, len - pos, &m);

    out->blocked = (out->score >= o.block_score) ? 1 : 0;
    out->warned = (out->score >= o.warn_score) ? 1 : 0;
    return CMDI_OK;
}
