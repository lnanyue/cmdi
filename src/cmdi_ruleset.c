/*
 * cmdi_ruleset.c — 规则集职责：二进制规则包(Flat Blob)的加载、完整性校验、命令查表
 *
 * 只依赖 cmdi.h + cmdi_internal.h；不包含任何检测逻辑、不包含规则数据本身。
 * 规则包由 tools/rulec.py 从 rules/rules.yaml 编译生成，运行期以文件形式独立分发。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cmdi_internal.h"

/* ==================== 工具 ==================== */
static uint32_t fnv1a32(const char *p, size_t len) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < len; i++) { h ^= (uint8_t)p[i]; h *= 16777619u; }
    return h ? h : 1u; /* 0 保留给空槽 */
}

static uint32_t crc32_update(uint32_t crc, const uint8_t *p, size_t len) {
    for (size_t i = 0; i < len; i++) {
        crc ^= p[i];
        for (int k = 0; k < 8; k++)
            crc = (crc >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(crc & 1u)));
    }
    return crc;
}

/* CRC32 覆盖除 checksum 字段自身(4 字节按 0 计)外的全部 blob */
static uint32_t blob_crc32(const uint8_t *blob, size_t len) {
    const size_t cs_off = offsetof(CmdiHeader, checksum);
    uint32_t crc = 0xFFFFFFFFu;
    static const uint8_t zero4[4] = {0, 0, 0, 0};
    crc = crc32_update(crc, blob, cs_off);
    crc = crc32_update(crc, zero4, sizeof zero4);
    crc = crc32_update(crc, blob + cs_off + 4, len - cs_off - 4);
    return ~crc;
}

static int is_pow2(uint32_t v) { return v != 0 && (v & (v - 1)) == 0; }

/* 结构校验：长度、魔数、版本、标志、参数范围、总大小 */
static cmdi_status_t validate_header(const cmdi_ruleset_t *rs) {
    const CmdiHeader *h = cmdi_hdr(rs);
    const uint32_t len = rs->size;
    if (len < sizeof(CmdiHeader) || len > CMDI_MAX_BLOB_SIZE) return CMDI_ERR_SIZE;
    if (h->magic != CMDI_RULESET_MAGIC) return CMDI_ERR_MAGIC;
    if (h->format_version != CMDI_RULESET_FORMAT_VERSION) return CMDI_ERR_VERSION;
    if (h->flags != 0u) return CMDI_ERR_LAYOUT;
    if ((h->feat_flags & ~CMDI_FEAT_ALL) != 0u) return CMDI_ERR_LAYOUT;
    if (CMDI_PARAM_OBF_CMD(h) > 200u || CMDI_PARAM_REDIR_BASE(h) > 200u ||
        CMDI_PARAM_ENCODED(h) > 250u || CMDI_PARAM_DECODE_DEPTH(h) > 4u) return CMDI_ERR_LAYOUT;
    if (h->total_size != len) return CMDI_ERR_SIZE;
    return CMDI_OK;
}

/* 布局校验：槽数 2^n、槽表与字符串池必须完整落在 blob 内且互不重叠 */
static cmdi_status_t validate_layout(const cmdi_ruleset_t *rs) {
    const CmdiHeader *h = cmdi_hdr(rs);
    const uint32_t len = rs->size;
    if (!is_pow2(h->hash_mask + 1u) || h->hash_mask == 0u) return CMDI_ERR_LAYOUT;
    if (h->rule_count == 0u || h->rule_count > h->hash_mask + 1u) return CMDI_ERR_LAYOUT;
    if (h->hash_off < sizeof(CmdiHeader) || (h->hash_off & 7u) != 0u) return CMDI_ERR_LAYOUT;
    if (h->hash_off > len) return CMDI_ERR_LAYOUT;
    uint64_t slot_end = (uint64_t)h->hash_off + (uint64_t)(h->hash_mask + 1u) * sizeof(CmdiSlot);
    if (slot_end > len) return CMDI_ERR_LAYOUT;
    if (h->str_off < slot_end || h->str_size == 0u) return CMDI_ERR_LAYOUT;
    if ((uint64_t)h->str_off + h->str_size > len) return CMDI_ERR_LAYOUT;
    return CMDI_OK;
}

/* 规则名允许字符：可打印 ASCII 且非大写 */
static bool slot_name_char_ok(unsigned char c) {
    if (c < 0x21u || c > 0x7Eu) return false;
    return c < 'A' || c > 'Z';
}

/* 内容校验：非空槽计数、逐槽名称/偏移/哈希/字符集/类别 */
static cmdi_status_t validate_slots(const cmdi_ruleset_t *rs) {
    const CmdiHeader *h = cmdi_hdr(rs);
    const CmdiSlot *slots = cmdi_slots(rs);
    const char *pool = cmdi_pool(rs);
    uint32_t used = 0;
    for (uint32_t i = 0; i <= h->hash_mask; i++) {
        const CmdiSlot *s = &slots[i];
        if (s->hash == 0u) continue;
        used++;
        if (s->str_len == 0u || s->str_len > 63u) return CMDI_ERR_CONTENT;
        if ((uint64_t)s->str_off + s->str_len > h->str_size) return CMDI_ERR_CONTENT;
        if (s->category >= CMDI_NUM_CATEGORIES) return CMDI_ERR_CONTENT;
        const char *name = pool + s->str_off;
        for (uint32_t k = 0; k < s->str_len; k++)
            if (!slot_name_char_ok((unsigned char)name[k])) return CMDI_ERR_CONTENT;
        if (fnv1a32(name, s->str_len) != s->hash) return CMDI_ERR_CONTENT;
    }
    if (used != h->rule_count) return CMDI_ERR_CONTENT;
    return CMDI_OK;
}

/* 校验已经拷贝到 rs->blob 的规则包，按“结构 → 布局 → 校验和 → 内容”顺序，避免错误归因 */
static cmdi_status_t validate_ruleset(const cmdi_ruleset_t *rs) {
    cmdi_status_t st = validate_header(rs);
    if (st != CMDI_OK) return st;
    st = validate_layout(rs);
    if (st != CMDI_OK) return st;
    if (blob_crc32(rs->blob, rs->size) != cmdi_hdr(rs)->checksum) return CMDI_ERR_CHECKSUM;
    return validate_slots(rs);
}

/* ==================== 公共：加载 / 释放 / 信息 ==================== */
cmdi_status_t cmdi_ruleset_load_memory(const void *buf, size_t len, cmdi_ruleset_t **out) {
    if (!buf || !out) return CMDI_ERR_ARG;
    *out = NULL;
    if (len < sizeof(CmdiHeader) || len > CMDI_MAX_BLOB_SIZE) return CMDI_ERR_SIZE;

    cmdi_ruleset_t *rs = (cmdi_ruleset_t *)malloc(sizeof(cmdi_ruleset_t) + len);
    if (!rs) return CMDI_ERR_ALLOC;
    rs->size = (uint32_t)len;
    memcpy(rs->blob, buf, len);

    cmdi_status_t st = validate_ruleset(rs);
    if (st != CMDI_OK) { free(rs); return st; }
    *out = rs;
    return CMDI_OK;
}

cmdi_status_t cmdi_ruleset_load_file(const char *path, cmdi_ruleset_t **out) {
    if (!path || !out) return CMDI_ERR_ARG;
    *out = NULL;
    FILE *fp = fopen(path, "rb");
    if (!fp) return CMDI_ERR_IO;
    uint8_t *tmp = NULL;
    long fsz;
    if (fseek(fp, 0, SEEK_END) != 0)   { fclose(fp); return CMDI_ERR_IO; }
    fsz = ftell(fp);
    if (fsz < 0 || fseek(fp, 0, SEEK_SET) != 0) { fclose(fp); return CMDI_ERR_IO; }
    if ((uint64_t)fsz < sizeof(CmdiHeader) || (uint64_t)fsz > CMDI_MAX_BLOB_SIZE) {
        fclose(fp);
        return CMDI_ERR_SIZE;
    }
    tmp = (uint8_t *)malloc((size_t)fsz);
    if (!tmp) { fclose(fp); return CMDI_ERR_ALLOC; }
    size_t got = fread(tmp, 1, (size_t)fsz, fp);
    fclose(fp);
    if (got != (size_t)fsz) { free(tmp); return CMDI_ERR_IO; }
    cmdi_status_t st = cmdi_ruleset_load_memory(tmp, got, out);
    free(tmp);
    return st;
}

void cmdi_ruleset_free(cmdi_ruleset_t *rs) { free(rs); }

int cmdi_ruleset_info(const cmdi_ruleset_t *rs, cmdi_minfo_t *out) {
    if (!rs || !out) return -1;
    const CmdiHeader *h = cmdi_hdr(rs);
    out->format_version = h->format_version;
    out->rule_count     = h->rule_count;
    out->slot_count     = h->hash_mask + 1u;
    out->blob_size      = h->total_size;
    out->pool_size      = h->str_size;
    out->checksum       = h->checksum;
    return 0;
}

const char *cmdi_status_str(cmdi_status_t st) {
    switch (st) {
        case CMDI_OK:            return "OK";
        case CMDI_ERR_ARG:       return "ARG";
        case CMDI_ERR_IO:        return "IO";
        case CMDI_ERR_SIZE:      return "SIZE";
        case CMDI_ERR_MAGIC:     return "MAGIC";
        case CMDI_ERR_VERSION:   return "VERSION";
        case CMDI_ERR_LAYOUT:    return "LAYOUT";
        case CMDI_ERR_CHECKSUM:  return "CHECKSUM";
        case CMDI_ERR_CONTENT:   return "CONTENT";
        case CMDI_ERR_ALLOC:     return "ALLOC";
        case CMDI_ERR_HTTP:      return "HTTP";
        default:                 return "UNKNOWN";
    }
}

const char *cmdi_version(void) { return CMDI_VERSION_STRING; }
uint32_t cmdi_api_version(void) { return CMDI_API_VERSION; }

/* ==================== 规则集：命令查表（O(1) 线性探测 + 全串比对） ==================== */
const CmdiSlot *cmdi_rs_lookup(const cmdi_ruleset_t *rs, const char *name, size_t len) {
    if (!rs || !name || len == 0 || len > 63) return NULL;
    const CmdiHeader *h = cmdi_hdr(rs);
    const CmdiSlot *slots = cmdi_slots(rs);
    const char *pool = cmdi_pool(rs);
    uint32_t hash = fnv1a32(name, len);
    uint32_t idx = hash & h->hash_mask;
    for (uint32_t step = 0; step <= h->hash_mask; step++) {
        const CmdiSlot *s = &slots[(idx + step) & h->hash_mask];
        if (s->hash == 0u) return NULL;
        if (s->hash == hash && s->str_len == len && memcmp(pool + s->str_off, name, len) == 0)
            return s;
    }
    return NULL;
}
