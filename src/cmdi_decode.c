/*
 * cmdi_decode.c — 混淆载荷解码器（无状态纯函数；输入/输出均为受限栈缓冲）
 *
 *   scan_has_escapement       shell 元字符查表快扫（用于全局抑制判断）
 *   decode_backslash_escapes  printf / echo -e 风格 \xHH、\NNN、\uHHHH 还原
 *   b64_decode_text           base64 -> 可读文本（UTF-16LE 自动转 ASCII）
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "cmdi_eval.h"

/* ==================== 元字符扫描 ==================== */
static const unsigned char ESC_TBL[256] = {
    [';'] = 1, ['|'] = 1, ['&'] = 1, ['$'] = 1, ['`'] = 1,
    ['('] = 1, [')'] = 1, ['<'] = 1, ['>'] = 1
};

bool scan_has_escapement(const char *s, size_t len) {
    /* 查表快扫（避免每个字节 9 次分支比较） */
    const unsigned char *u = (const unsigned char *)s;
    for (size_t i = 0; i < len; i++) {
        if (ESC_TBL[u[i]]) return true;
    }
    return false;
}

/* ==================== 字节流 → 可读文本 ==================== */
/* UTF-16LE 判定（隔字节为 0 过半）并把字节流文本化：丢弃 NUL，非可打印字节替换为空格 */
static size_t bytes_to_text(const uint8_t *bytes, size_t nb, char *out, size_t cap) {
    bool utf16 = false;
    if (nb >= 4 && (nb % 2) == 0) {
        size_t zeros = 0;
        for (size_t i = 1; i < nb; i += 2) if (bytes[i] == 0) zeros++;
        if (zeros * 2 >= nb / 2) utf16 = true;
    }
    size_t o = 0;
    for (size_t i = 0; i < nb && o + 1 < cap; i += utf16 ? 2 : 1) {
        uint8_t b = bytes[i];
        if (b == 0) continue;
        if ((b >= 0x20 && b < 0x7F) || b == '\n' || b == '\t' || b == '\r') out[o++] = (char)b;
        else out[o++] = ' ';
    }
    out[o] = '\0';
    return o;
}

/* ==================== base64 / 十六进制 ==================== */
#define DEC_MAX_BYTES 768

/* 解码 base64 载荷为可读文本（UTF-16LE 自动转 ASCII，非可打印字节替换为空格）；返回输出长度，0=非 base64 */
size_t b64_decode_text(const char *in, uint16_t len, char *out, size_t cap) {
    uint8_t bytes[DEC_MAX_BYTES];
    size_t nb = 0;
    int acc = 0, bits = 0;
    for (uint16_t i = 0; i < len && nb < sizeof bytes; i++) {
        char c = in[i];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
        if (c == '=') break;
        int v = cmdi_b64val(c);
        if (v < 0) return 0;
        acc = ((acc << 6) | v) & 0xFFFFF;
        bits += 6;
        if (bits >= 8) { bits -= 8; bytes[nb++] = (uint8_t)((acc >> bits) & 0xFF); }
    }
    if (nb == 0) return 0;
    return bytes_to_text(bytes, nb, out, cap);
}

/* 读取两个十六进制字符为一个字节 */
static bool scan_hex2(const char *w, uint16_t len, uint16_t i, int *out) {
    if (i + 1 >= len) return false;
    int h = cmdi_hexval(w[i]), l = cmdi_hexval(w[i + 1]);
    if (h < 0 || l < 0) return false;
    *out = (h << 4) | l;
    return true;
}

/* 判定 xxd 转储格式：首行以十六进制地址 + ':' 开头 */
static bool hex_is_dump(const char *in, uint16_t len) {
    for (uint16_t k = 0; k < len && in[k] != '\n' && k < 16; k++) {
        if (in[k] == ':') {
            if (k == 0) return false;
            for (uint16_t j = 0; j < k; j++)
                if (cmdi_hexval(in[j]) < 0) return false;
            return true;
        }
        if (cmdi_hexval(in[k]) < 0) return false;
    }
    return false;
}

/* 连续十六进制（可含空白）读一个字节；返回 false 表示遇到非法字符 */
static bool hex_read_plain(const char *in, uint16_t len, uint16_t *ip,
                           uint8_t *bytes, size_t *nbp) {
    uint16_t i = *ip;
    char c = in[i];
    if (c == ' ' || c == '\t' || c == '\r' || c == '\n') { *ip = (uint16_t)(i + 1); return true; }
    int hv = 0;
    if (!scan_hex2(in, len, i, &hv)) {
        if (i + 1 >= len) { *ip = len; return true; }
        return false;
    }
    bytes[(*nbp)++] = (uint8_t)hv;
    *ip = (uint16_t)(i + 2);
    return true;
}

/* xxd 转储行：跳到 ':' 后读取单空格分隔的十六进制字节；连续两个空格起为 ASCII 列 */
static void hex_read_dump_line(const char *in, uint16_t len, uint16_t *ip,
                               uint8_t *bytes, size_t *nbp) {
    uint16_t i = *ip;
    while (i < len && in[i] != ':' && in[i] != '\n') i++;
    if (i >= len) { *ip = i; return; }
    if (in[i] == '\n') { *ip = (uint16_t)(i + 1); return; }
    i++;
    while (i < len && in[i] != '\n' && *nbp < DEC_MAX_BYTES) {
        if (in[i] == ' ') {
            if (i + 1 < len && in[i + 1] == ' ') break;
            i++;
            continue;
        }
        int hv = 0;
        if (!scan_hex2(in, len, i, &hv)) break;
        bytes[(*nbp)++] = (uint8_t)hv;
        i = (uint16_t)(i + 2);
    }
    while (i < len && in[i] != '\n') i++;
    if (i < len) i++;
    *ip = i;
}

/* 十六进制 → 可读文本（xxd -r [-p] 风格）：支持连续十六进制（可含空白）与 xxd 转储行
 * （地址: 字节组  ASCII 列）。非可打印字节替换为空格；返回输出长度，0=无有效解码。 */
size_t hex_decode_text(const char *in, uint16_t len, char *out, size_t cap) {
    uint8_t bytes[DEC_MAX_BYTES];
    size_t nb = 0;
    bool dump = hex_is_dump(in, len);
    uint16_t i = 0;
    while (i < len && nb < sizeof bytes) {
        if (dump) {
            hex_read_dump_line(in, len, &i, bytes, &nb);
        } else if (!hex_read_plain(in, len, &i, bytes, &nb)) {
            return 0;
        }
    }
    if (nb == 0) return 0;
    return bytes_to_text(bytes, nb, out, cap);
}

/* ==================== 反斜杠转义序列 ==================== */
/* 1..3 位八进制转义；返回消耗后的位置，*val 输出字节值 */
static uint16_t scan_oct3(const char *w, uint16_t len, uint16_t i, int *val) {
    int v = 0, nd = 0;
    while (i < len && nd < 3 && w[i] >= '0' && w[i] <= '7') {
        v = v * 8 + (w[i] - '0');
        i++;
        nd++;
    }
    *val = v & 0xFF;
    return i;
}

/* 常见单字符转义（\a \b \f \n \r \t \v \\ \' \"） */
static bool simple_esc_char(char e, char *out) {
    switch (e) {
        case 'a': *out = '\a'; return true;
        case 'b': *out = '\b'; return true;
        case 'f': *out = '\f'; return true;
        case 'n': *out = '\n'; return true;
        case 'r': *out = '\r'; return true;
        case 't': *out = '\t'; return true;
        case 'v': *out = '\v'; return true;
        case '\\': case '\'': case '"': *out = e; return true;
        default: return false;
    }
}

/* 无启发式反转义（printf 格式串与 %b 参数用）：\a \b \f \n \r \t \v \\ \' \" \xHH \NNN；
 * 未知转义保留反斜杠本身；返回写入长度。 */
size_t unescape_simple(const char *w, uint16_t len, char *out, size_t cap) {
    size_t o = 0;
    for (uint16_t i = 0; i < len && o + 1 < cap; ) {
        char c = w[i];
        if (c != '\\' || i + 1 >= len) { out[o++] = c; i++; continue; }
        char e = w[i + 1], ec;
        if (simple_esc_char(e, &ec)) { out[o++] = ec; i = (uint16_t)(i + 2); continue; }
        int hv = 0;
        if ((e == 'x' || e == 'X') && scan_hex2(w, len, (uint16_t)(i + 2), &hv)) {
            out[o++] = (char)hv;
            i = (uint16_t)(i + 4);
            continue;
        }
        if (e >= '0' && e <= '7') {
            int ov = 0;
            i = scan_oct3(w, len, (uint16_t)(i + 1), &ov);
            out[o++] = (char)ov;
            continue;
        }
        out[o++] = c;
        i++;
    }
    out[o] = '\0';
    return o;
}

/* \uHHHH（ASCII 范围）；i 指向 'u'，成功返回 true */
static bool scan_u4(const char *w, uint16_t len, uint16_t i, char *out) {
    if (i + 4 >= len) return false;
    int h[4];
    for (int k = 0; k < 4; k++) h[k] = cmdi_hexval(w[i + 1 + (uint16_t)k]);
    for (int k = 0; k < 4; k++)
        if (h[k] < 0) return false;
    uint32_t cp = ((uint32_t)h[0] << 12) | ((uint32_t)h[1] << 8) |
                  ((uint32_t)h[2] << 4) | (uint32_t)h[3];
    if (cp < 0x20u || cp >= 0x7Fu) return false;
    *out = (char)cp;
    return true;
}

/* 解码结果校验：至少解码出一个转义、长度 >=4 且 >=85% 可打印 */
static bool decoded_text_ok(const char *out, size_t o, bool any) {
    if (!any || o < 4) return false;
    size_t printable = 0;
    for (size_t k = 0; k < o; k++) {
        unsigned char b = (unsigned char)out[k];
        if ((b >= 0x20 && b < 0x7F) || b == '\n' || b == '\t' || b == '\r') printable++;
    }
    return printable * 100 >= o * 85;
}

/* 解码反斜杠转义：\xHH、\NNN（1..3 位八进制）、\uHHHH（ASCII 范围）。
 * 仅在至少解码出一个转义且结果 >=85% 可打印时返回解码长度，否则 0（视作普通文本）。
 * 用途：printf '\143\141\164 /etc/passwd'、echo -e "\x63\x61\x74 /etc/passwd" 等运行期构造。 */
size_t decode_backslash_escapes(const char *w, uint16_t len, char *out, size_t cap) {
    size_t o = 0;
    bool any = false;
    for (uint16_t i = 0; i < len && o + 1 < cap; ) {
        char c = w[i];
        if (c != '\\' || i + 1 >= len) { out[o++] = c; i++; continue; }
        char e = w[i + 1], dc = 0;
        int hv = 0;
        if ((e == 'x' || e == 'X') && scan_hex2(w, len, (uint16_t)(i + 2), &hv)) {
            out[o++] = (char)hv;
            i = (uint16_t)(i + 4);
            any = true;
            continue;
        }
        if (e == 'u' && scan_u4(w, len, (uint16_t)(i + 1), &dc)) {
            out[o++] = dc;
            i = (uint16_t)(i + 6);
            any = true;
            continue;
        }
        if (e >= '0' && e <= '7') {
            int ov = 0;
            i = scan_oct3(w, len, (uint16_t)(i + 1), &ov);
            out[o++] = (char)ov;
            any = true;
            continue;
        }
        out[o++] = c;
        if (o + 1 < cap) out[o++] = e;
        i = (uint16_t)(i + 2);
    }
    if (!decoded_text_ok(out, o, any)) return 0;
    out[o] = '\0';
    return o;
}
