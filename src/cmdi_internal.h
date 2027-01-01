/*
 * cmdi_internal.h — 引擎内部契约（不对外安装）：类别/参数类型/特性位与规则表结构
 *
 * 规则即代码：规则表（cmdi_rules_data.c）直接编译进引擎库，无外部规则包/运行期加载；
 * 查表实现位于 cmdi_rules.c（按命令名二分查找）。
 */
#ifndef CMDI_INTERNAL_H
#define CMDI_INTERNAL_H

#include "cmdi.h"
#include "cmdi_util.h"

#define CMDI_NUM_CATEGORIES 16
#define CMDI_STANDALONE_DIV  4      /* 无前置分隔符的首命令基础分折扣 */
#define CMDI_MAX_NEST_DEPTH  4      /* 脚本串递归解析深度 */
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

/* 参数类型 (0..7)，同时作为 CmdiRule.weight[] 的下标 */
enum {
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

/* 语法/评分特性开关 */
#define CMDI_FEAT_WIN_VAR      (1u << 0)  /* %VAR% / %VAR:~i,j% / !VAR! 变量切分 */
#define CMDI_FEAT_ANSI_DECODE  (1u << 1)  /* $'...' 解码后命令名还原（hex/八进制） */
#define CMDI_FEAT_BASE64_ENC   (1u << 2)  /* powershell -enc 载荷 base64/UTF-16LE 解码递归 */
#define CMDI_FEAT_VAR_SPLICE   (1u << 3)  /* 命令名字母片段 + 变量拼接还原（c${x}at） */
#define CMDI_FEAT_VAR_CMD      (1u << 4)  /* 命令位为变量且带敏感参数（$CMD /etc/passwd） */
#define CMDI_FEAT_KEYWORDS     (1u << 5)  /* 复合语句保留字/赋值前缀文法处理 */
#define CMDI_FEAT_ALL          (0x3Fu)

/* 单条规则（规则即代码：见 cmdi_rules_data.c 的 437 条表项） */
typedef struct {
    const char *name;      /* 命令名（小写 ASCII，NUL 结尾） */
    uint8_t     name_len;  /* 命令名长度（由 sizeof(name)-1 编译期求得） */
    uint8_t     base;      /* 基础分 0..100 */
    uint8_t     category;  /* CAT_* */
    uint8_t     weight[8]; /* 按 ARG_* 索引的参数档位 0..3（0=无） */
} CmdiRule;

/* 评分配置（原规则包头字段，现为代码常量） */
typedef struct {
    uint32_t feat_flags;                              /* CMDI_FEAT_* 位图 */
    uint8_t  weight_lut[4];                           /* 档位 0..3 -> 加分 */
    uint8_t  adj_matrix[CMDI_NUM_CATEGORIES][CMDI_NUM_CATEGORIES]; /* prev -> cur 加分 */
    uint8_t  obf_unknown_cmd;                         /* 未知命令 + 强混淆证据分值 */
    uint8_t  redirect_base;                           /* 仅重定向敏感目标基础分 */
    uint8_t  encoded_score;                           /* -enc/-EncodedCommand 判定分 */
    uint8_t  decode_max_depth;                        /* 编码载荷递归解码最大深度 */
} CmdiConfig;

/* 规则表与评分配置定义于 cmdi_rules_data.c */
extern const CmdiRule cmdi_rules_table[];
extern const uint32_t cmdi_rules_count;
extern const CmdiConfig cmdi_cfg;

/* 按已归一化的小写命令名二分查表；返回 NULL 表示未收录（实现位于 cmdi_rules.c） */
const CmdiRule *cmdi_rule_lookup(const char *name, size_t len);

#endif /* CMDI_INTERNAL_H */
