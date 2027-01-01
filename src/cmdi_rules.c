/*
 * cmdi_rules.c — 规则表查表与引擎信息接口（规则即代码，无外部规则包）
 *
 * 规则表与评分配置编译在 cmdi_rules_data.c；本文件只提供按命令名二分查找与公开信息接口。
 */
#include <string.h>

#include "cmdi_internal.h"

static int rule_name_cmp(const char *name, size_t len, const CmdiRule *rule) {
    size_t n = len < rule->name_len ? len : rule->name_len;
    int c = memcmp(name, rule->name, n);
    if (c != 0) return c;
    if (len == rule->name_len) return 0;
    return len < rule->name_len ? -1 : 1;
}

const CmdiRule *cmdi_rule_lookup(const char *name, size_t len) {
    if (!name || len == 0 || len > 63) return NULL;
    uint32_t lo = 0, hi = cmdi_rules_count;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        int c = rule_name_cmp(name, len, &cmdi_rules_table[mid]);
        if (c == 0) return &cmdi_rules_table[mid];
        if (c < 0) hi = mid;
        else lo = mid + 1;
    }
    return NULL;
}

void cmdi_info(cmdi_minfo_t *out) {
    if (!out) return;
    out->rule_count = cmdi_rules_count;
    out->table_size = (uint32_t)(cmdi_rules_count * sizeof(CmdiRule));
}

const char *cmdi_version(void) { return CMDI_VERSION_STRING; }
uint32_t cmdi_api_version(void) { return CMDI_API_VERSION; }
