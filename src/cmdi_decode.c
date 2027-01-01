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
/* 解码 base64 载荷为可读文本（UTF-16LE 自动转 ASCII，非可打印字节替换为空格）；返回输出长度，0=非 base64 */
size_t b64_decode_text(const char *in, uint16_t len, char *out, size_t cap) {
    uint8_t bytes[768];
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

/* 十六进制 → 可读文本（xxd -r [-p] 风格）：支持连续十六进制（可含空白）与 xxd 转储行
 * （地址: 字节组  ASCII 列）。非可打印字节替换为空格；返回输出长度，0=无有效解码。 */
size_t hex_decode_text(const char *in, uint16_t len, char *out, size_t cap) {
    uint8_t bytes[768];
    size_t nb = 0;
    bool dump = false;
    /* 判定 xxd 转储格式：首行以十六进制地址 + ':' 开头 */
    for (uint16_t k = 0; k < len && in[k] != '\n' && k < 16; k++) {
        if (in[k] == ':') {
            dump = k > 0;
            for (uint16_t j = 0; j < k && dump; j++)
                if (cmdi_hexval(in[j]) < 0) dump = false;
            break;
        }
        if (cmdi_hexval(in[k]) < 0) break;
    }
    uint16_t i = 0;
    while (i < len && nb < sizeof bytes) {
        if (!dump) {
            char c = in[i];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') { i++; continue; }
            if (i + 1 >= len) break;
            int h = cmdi_hexval(c), l = cmdi_hexval(in[i + 1]);
            if (h < 0 || l < 0) return 0;
            bytes[nb++] = (uint8_t)((h << 4) | l);
            i = (uint16_t)(i + 2);
            continue;
        }
        /* 转储行：跳到 ':' 后读取单空格分隔的十六进制字节；连续两个空格起为 ASCII 列 */
        while (i < len && in[i] != ':' && in[i] != '\n') i++;
        if (i >= len) break;
        if (in[i] == '\n') { i++; continue; }
        i++;
        while (i < len && in[i] != '\n' && nb < sizeof bytes) {
            if (in[i] == ' ') {
                if (i + 1 < len && in[i + 1] == ' ') break;
                i++;
                continue;
            }
            if (i + 1 < len && cmdi_hexval(in[i]) >= 0 && cmdi_hexval(in[i + 1]) >= 0) {
                bytes[nb++] = (uint8_t)((cmdi_hexval(in[i]) << 4) | cmdi_hexval(in[i + 1]));
                i = (uint16_t)(i + 2);
            } else break;
        }
        while (i < len && in[i] != '\n') i++;
        if (i < len) i++;
    }
    if (nb == 0) return 0;
    return bytes_to_text(bytes, nb, out, cap);
}

/* ==================== 反斜杠转义序列 ==================== */
/* 无启发式反转义（printf 格式串与 %b 参数用）：\a \b \f \n \r \t \v \\ \' \" \xHH \NNN；
 * 未知转义保留反斜杠本身；返回写入长度。 */
size_t unescape_simple(const char *w, uint16_t len, char *out, size_t cap) {
    size_t o = 0;
    for (uint16_t i = 0; i < len && o + 1 < cap; ) {
        char c = w[i];
        if (c != '\\' || i + 1 >= len) { out[o++] = c; i++; continue; }
        char e = w[i + 1];
        switch (e) {
            case 'a': out[o++] = '\a'; i = (uint16_t)(i + 2); continue;
            case 'b': out[o++] = '\b'; i = (uint16_t)(i + 2); continue;
            case 'f': out[o++] = '\f'; i = (uint16_t)(i + 2); continue;
            case 'n': out[o++] = '\n'; i = (uint16_t)(i + 2); continue;
            case 'r': out[o++] = '\r'; i = (uint16_t)(i + 2); continue;
            case 't': out[o++] = '\t'; i = (uint16_t)(i + 2); continue;
            case 'v': out[o++] = '\v'; i = (uint16_t)(i + 2); continue;
            case '\\': case '\'': case '"': out[o++] = e; i = (uint16_t)(i + 2); continue;
            default: break;
        }
        if ((e == 'x' || e == 'X') && i + 3 < len) {
            int h = cmdi_hexval(w[i + 2]), l = cmdi_hexval(w[i + 3]);
            if (h >= 0 && l >= 0) {
                out[o++] = (char)((h << 4) | l);
                i = (uint16_t)(i + 4);
                continue;
            }
        }
        if (e >= '0' && e <= '7') {
            uint16_t j = (uint16_t)(i + 1);
            int val = 0, nd = 0;
            while (j < len && nd < 3 && w[j] >= '0' && w[j] <= '7') {
                val = val * 8 + (w[j] - '0');
                j++;
                nd++;
            }
            out[o++] = (char)(val & 0xFF);
            i = j;
            continue;
        }
        out[o++] = c;
        i++;
    }
    out[o] = '\0';
    return o;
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
        char e = w[i + 1];
        if ((e == 'x' || e == 'X') && i + 3 < len) {
            int h = cmdi_hexval(w[i + 2]), l = cmdi_hexval(w[i + 3]);
            if (h >= 0 && l >= 0) {
                out[o++] = (char)((h << 4) | l);
                i = (uint16_t)(i + 4);
                any = true;
                continue;
            }
        }
        if (e == 'u' && i + 5 < len) {
            int h0 = cmdi_hexval(w[i + 2]), h1 = cmdi_hexval(w[i + 3]), h2 = cmdi_hexval(w[i + 4]), h3 = cmdi_hexval(w[i + 5]);
            if (h0 >= 0 && h1 >= 0 && h2 >= 0 && h3 >= 0) {
                uint32_t cp = ((uint32_t)h0 << 12) | ((uint32_t)h1 << 8) | ((uint32_t)h2 << 4) | (uint32_t)h3;
                if (cp >= 0x20u && cp < 0x7Fu) {
                    out[o++] = (char)cp;
                    i = (uint16_t)(i + 6);
                    any = true;
                    continue;
                }
            }
        }
        if (e >= '0' && e <= '7') {
            uint16_t j = (uint16_t)(i + 1);
            int val = 0, nd = 0;
            while (j < len && nd < 3 && w[j] >= '0' && w[j] <= '7') {
                val = val * 8 + (w[j] - '0');
                j++;
                nd++;
            }
            out[o++] = (char)(val & 0xFF);
            i = j;
            any = true;
            continue;
        }
        out[o++] = c;
        if (o + 1 < cap) out[o++] = e;
        i = (uint16_t)(i + 2);
    }
    if (!any || o < 4) return 0;
    size_t printable = 0;
    for (size_t k = 0; k < o; k++) {
        unsigned char b = (unsigned char)out[k];
        if ((b >= 0x20 && b < 0x7F) || b == '\n' || b == '\t' || b == '\r') printable++;
    }
    if (printable * 100 < o * 85) return 0;
    out[o] = '\0';
    return o;
}
