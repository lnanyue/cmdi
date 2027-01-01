/*
 * cmdi_internal.h — 引擎与规则集之间的内部契约（不对外安装）
 *
 * 规则包 Flat Binary Blob 布局（小端宿主；多字节字段均为 uint32_t，天然 4 字节对齐）：
 *   偏移 0     CmdiHeader (308 B)
 *   偏移 312   CmdiSlot[slot_count]（每条 16 B）
 *   偏移 X     String Pool（str_size B，含末尾 '\0' 填充）
 *   total_size = ALIGN8(X)
 *
 * CmdiHeader:
 *   0x00 magic          0x32564D43 ("CMV2")
 *   0x04 format_version 3
 *   0x08 flags          0（保留，必须为 0）
 *   0x0C rule_count     规则条数
 *   0x10 total_size     整个 blob 字节数（必须等于加载长度）
 *   0x14 checksum       CRC32(整个 blob，但本字段 4 字节按 0 计)
 *   0x18 hash_mask      槽数 = hash_mask + 1（2^n - 1）
 *   0x1C hash_off       槽表在 blob 中的偏移
 *   0x20 str_off        字符串池偏移
 *   0x24 str_size       字符串池长度（含 NUL）
 *   0x28 feat_flags     语法/方言评分特性开关（CMDI_FEAT_* 位图，v3 起启用）
 *   0x2C syntax_params  评分配置（4 字节，见 CMDI_PARAM_* 宏）
 *   0x30 weight_lut[4]  2-bit 档位(0..3) -> 分值
 *   0x34 adj_matrix[16][16] 类别有向邻接矩阵（prev -> cur 加分）
 *
 * CmdiSlot (16 B):
 *   0x00 hash       FNV-1a 32（0 保留表示空槽）；与命令名全串比对，碰撞仅多探测一次
 *   0x04 str_off    相对字符串池起点的偏移
 *   0x08 arg_2bit   16 种参数类型 × 2-bit 档位
 *   0x0C str_len    命令名长度（1..63，ASCII 小写）
 *   0x0E base_score 命令基础分
 *   0x0F category   函数类别 (0..15)
 */
#ifndef CMDI_INTERNAL_H
#define CMDI_INTERNAL_H

#include "cmdi_v2.h"
#include "cmdi_util.h"

#define CMDI_NUM_CATEGORIES 16
#define CMDI_STANDALONE_DIV  4      /* 无前置分隔符的首命令基础分折扣 */
#define CMDI_MAX_NEST_DEPTH  4      /* 脚本串递归解析深度 */
#define CMDI_MAX_BLOB_SIZE   (16u * 1024u * 1024u) /* 规则包大小上限（防超大输入截断/内存耗尽） */
#define CMDI_WBUF            512    /* 单 Token 解码缓冲 */

/* 函数类别 (0..15) */
enum {
    CAT_NONE        = 0,
    CAT_PASSTHROUGH = 1, /* echo/true/: 透传，不覆盖 prev_cat */
    CAT_QUERY       = 2, /* id/whoami/uname/ps/env/系统侦察 */
    CAT_FILE_READ   = 3, /* cat/head/tail/find/ls */
    CAT_NET_OUT     = 4, /* curl/wget/nc/scp */
    CAT_EXEC_INTERP = 5, /* sh/bash/python/perl/powershell/cmd/awk/sed */
    CAT_DECODE      = 6, /* base64/xxd/certutil/openssl */
    CAT_WRITE_PRIV  = 7, /* cp/mv/chmod/crontab/systemctl/包管理 */
    CAT_EXEC_DIRECT = 8, /* env/sudo/xargs/nohup/wmic 等包装器/启动器 */
    CAT_ARCHIVE     = 9, /* tar/zip/gzip */
    CAT_DESTROY     = 10,/* rm/dd/mkfs/format/diskpart */
    CAT_ENV         = 11 /* export/set/source/alias */
};

/* 参数类型 (0..15)，对应 2-bit 权重表槽位 */
enum {
    /* 0 保留（原 ARG_NONE，未使用；保持 2-bit 槽位编号与规则包兼容） */
    ARG_PLAIN    = 1, /* 普通单词/数字 */
    ARG_PATH_SYS = 2, /* /etc/ /bin/ /proc/ /dev/tcp/ C:\Windows ... */
    ARG_OPT_EXEC = 3, /* -c -e -d --decode /c /k -rf 等高危开关 */
    ARG_URL_IP   = 4, /* http:// https:// ftp:// IPv4 */
    ARG_VAR_EXP  = 5, /* $VAR ${...} %COMSPEC% */
    ARG_GLOB     = 6, /* 路径 glob */
    ARG_PATH_TMP = 7  /* 可写临时目录 /tmp /var/tmp /dev/shm（webshell 落地常见） */
};

/* 混淆标记位图 */
#define OBF_QUOTE_SPLIT  (1u << 0)
#define OBF_ESCAPE       (1u << 1)
#define OBF_LINE_CONT    (1u << 2)
#define OBF_ANSI_C       (1u << 3)
#define OBF_IFS_ABUSE    (1u << 4)
#define OBF_GLOB_PATH    (1u << 5)
#define OBF_DEPTH_DOS    (1u << 6)
#define OBF_BRACE_EXPAND (1u << 7)

/* v3 语法/评分特性开关（规则包头 feat_flags） */
#define CMDI_FEAT_WIN_VAR      (1u << 0)  /* %VAR% / %VAR:~i,j% / !VAR! 变量切分 */
#define CMDI_FEAT_ANSI_DECODE  (1u << 1)  /* $'...' 解码后命令名还原（hex/八进制） */
#define CMDI_FEAT_BASE64_ENC   (1u << 2)  /* powershell -enc 载荷 base64/UTF-16LE 解码递归 */
#define CMDI_FEAT_VAR_SPLICE   (1u << 3)  /* 命令名字母片段 + 变量拼接还原（c${x}at） */
#define CMDI_FEAT_VAR_CMD      (1u << 4)  /* 命令位为变量且带敏感参数（$CMD /etc/passwd） */
#define CMDI_FEAT_KEYWORDS     (1u << 5)  /* 复合语句保留字/赋值前缀文法处理 */
#define CMDI_FEAT_ALL          (0x3Fu)

/* syntax_params 字节布局（小端）：
 *   byte0  obf_unknown_cmd  未知命令 + 强混淆证据（引号拆分/ANSI-C/短纯字母转义）分值
 *   byte1  redirect_base    仅重定向敏感目标（无命令）时的基础分
 *   byte2  encoded_score    powershell -enc / -EncodedCommand 直接判定分
 *   byte3  decode_max_depth 编码载荷递归解码最大深度（0 关闭）
 */
#define CMDI_PARAM_OBF_CMD(h)       ((uint8_t)((h)->syntax_params & 0xFFu))
#define CMDI_PARAM_REDIR_BASE(h)    ((uint8_t)(((h)->syntax_params >> 8) & 0xFFu))
#define CMDI_PARAM_ENCODED(h)       ((uint8_t)(((h)->syntax_params >> 16) & 0xFFu))
#define CMDI_PARAM_DECODE_DEPTH(h)  ((uint8_t)(((h)->syntax_params >> 24) & 0xFFu))

typedef struct {
    uint32_t magic;
    uint32_t format_version;
    uint32_t flags;
    uint32_t rule_count;
    uint32_t total_size;
    uint32_t checksum;
    uint32_t hash_mask;
    uint32_t hash_off;
    uint32_t str_off;
    uint32_t str_size;
    uint32_t feat_flags;
    uint32_t syntax_params;
    uint8_t  weight_lut[4];
    uint8_t  adj_matrix[CMDI_NUM_CATEGORIES][CMDI_NUM_CATEGORIES];
} CmdiHeader;

typedef struct {
    uint32_t hash;
    uint32_t str_off;
    uint32_t arg_2bit;
    uint16_t str_len;
    uint8_t  base_score;
    uint8_t  category;
} CmdiSlot;

_Static_assert(sizeof(CmdiHeader) == 308, "CmdiHeader layout must match rules/README + rulec.py");
_Static_assert(sizeof(CmdiSlot) == 16, "CmdiSlot must stay 16 bytes");

/* 规则集对象：只读 blob（size 为实际 blob 字节数） */
struct cmdi_ruleset {
    uint32_t size;
    _Alignas(8) uint8_t blob[];
};

static inline const CmdiHeader *cmdi_hdr(const cmdi_ruleset_t *rs) {
    return (const CmdiHeader *)rs->blob;
}
static inline const CmdiSlot *cmdi_slots(const cmdi_ruleset_t *rs) {
    return (const CmdiSlot *)(rs->blob + cmdi_hdr(rs)->hash_off);
}
static inline const char *cmdi_pool(const cmdi_ruleset_t *rs) {
    return (const char *)(rs->blob + cmdi_hdr(rs)->str_off);
}

/* 规则集职责：在槽表里按“已归一化小写命令名”查表（线性探测，命中需全串比对）。
 * 实现位于 cmdi_ruleset.c；返回 NULL 表示未收录。 */
const CmdiSlot *cmdi_rs_lookup(const cmdi_ruleset_t *rs, const char *name, size_t len);

#endif /* CMDI_INTERNAL_H */
