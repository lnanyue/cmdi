#ifndef CMDI_UTIL_H
#define CMDI_UTIL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static inline char cmdi_ascii_lower(char c) {
    return (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
}

static inline int cmdi_hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static inline int cmdi_b64val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+' || c == '-') return 62;
    if (c == '/' || c == '_') return 63;
    return -1;
}

static inline size_t cmdi_ci_find(const char *hay, size_t hlen, const char *needle, size_t nlen) {
    if (nlen == 0 || nlen > hlen) return (size_t)-1;
    for (size_t i = 0; i + nlen <= hlen; i++) {
        size_t k = 0;
        while (k < nlen && cmdi_ascii_lower(hay[i + k]) == cmdi_ascii_lower(needle[k])) k++;
        if (k == nlen) return i;
    }
    return (size_t)-1;
}

static inline bool cmdi_ci_eq(const char *hay, const char *lit, size_t n) {
    for (size_t i = 0; i < n; i++)
        if (cmdi_ascii_lower(hay[i]) != cmdi_ascii_lower(lit[i])) return false;
    return true;
}

static inline bool cmdi_ci_suffix(const char *w, size_t len, const char *lower_suf, bool boundary) {
    size_t sl = strlen(lower_suf);
    if (len < sl || !cmdi_ci_eq(w + len - sl, lower_suf, sl)) return false;
    if (!boundary || len == sl) return true;
    unsigned char prev = (unsigned char)w[len - sl - 1];
    bool word = (prev >= '0' && prev <= '9') || (prev >= 'A' && prev <= 'Z') ||
                (prev >= 'a' && prev <= 'z') || prev == '_';
    return !word;
}

#endif
