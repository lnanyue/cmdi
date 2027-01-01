#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "cmdi_eval.h"

static const unsigned char ESC_TBL[256] = {
    [';'] = 1, ['|'] = 1, ['&'] = 1, ['$'] = 1, ['`'] = 1,
    ['('] = 1, [')'] = 1, ['<'] = 1, ['>'] = 1
};

bool scan_has_escapement(const char *s, size_t len) {

    const unsigned char *u = (const unsigned char *)s;
    for (size_t i = 0; i < len; i++) {
        if (ESC_TBL[u[i]]) return true;
    }
    return false;
}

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

#define DEC_MAX_BYTES 768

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

static bool scan_hex2(const char *w, uint16_t len, uint16_t i, int *out) {
    if (i + 1 >= len) return false;
    int h = cmdi_hexval(w[i]), l = cmdi_hexval(w[i + 1]);
    if (h < 0 || l < 0) return false;
    *out = (h << 4) | l;
    return true;
}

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

static bool decoded_text_ok(const char *out, size_t o, bool any) {
    if (!any || o < 4) return false;
    size_t printable = 0;
    for (size_t k = 0; k < o; k++) {
        unsigned char b = (unsigned char)out[k];
        if ((b >= 0x20 && b < 0x7F) || b == '\n' || b == '\t' || b == '\r') printable++;
    }
    return printable * 100 >= o * 85;
}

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
