/*
 * cmdi_http.h — WAF 框架侧 HTTP/1.x 上下文适配层（可选组件，不属于命令注入引擎库）
 *
 * 边界：
 *   libcmdi_v2（引擎库）只负责“单条命令串”检查（cmdi_eval），不感知 HTTP。
 *   本适配层位于 WAF 框架层，负责从原始 HTTP/1.x 请求取参与有界解码，再逐值调用
 *   cmdi_eval 并汇总最高分；独立编译为 libcmdi_http.a（waf/cmdi_http.c）。
 *
 * 输入：一条完整的逻辑 HTTP/1.x 请求（请求行 + 头部 + 已去分块编码的报文体）。
 * 行为：提取 path / query / form / JSON 字符串 / multipart 文本域 / cookie / 非结构头部，
 *       每个值做有界 URL 解码（1..decode_layers 层），逐值调用 cmdi_eval，取最高分作为请求分。
 * 约束：零 malloc（值缓冲固定 4 KiB，超长截断并置 truncated 位）；请求超过上限的部分不解析；
 *       仅作检测，不做转发/认证/协议终结。
 */
#ifndef CMDI_HTTP_H
#define CMDI_HTTP_H

#include <stdbool.h>

#include "cmdi_v2.h"

#ifdef __cplusplus
extern "C" {
#endif

#define CMDI_HTTP_NAME_MAX        48u   /* 参数名/头名截断长度（含 NUL） */
#define CMDI_HTTP_BODY_MAX_DEF    (256u * 1024u)
#define CMDI_HTTP_PARAMS_MAX_DEF  256u
#define CMDI_HTTP_DECODE_LAYERS_DEF 2u

/* 截断/跳过位图（cmdi_http_result_t.truncated） */
#define CMDI_HTTP_TRUNC_PARAMS    (1u << 0)  /* 参数数超过 max_params，超出部分未扫描 */
#define CMDI_HTTP_TRUNC_BODY      (1u << 1)  /* 报文体超过 max_body，超出部分未扫描 */
#define CMDI_HTTP_TRUNC_VALUE     (1u << 2)  /* 单个值/名称超过内部缓冲被截断 */
#define CMDI_HTTP_SKIP_MALFORMED  (1u << 3)  /* 部分行/参数格式非法被跳过 */

typedef enum {
    CMDI_SRC_PATH   = 0,  /* URL 路径（已解码） */
    CMDI_SRC_QUERY  = 1,  /* URL 查询串参数 */
    CMDI_SRC_FORM   = 2,  /* application/x-www-form-urlencoded 字段 */
    CMDI_SRC_JSON   = 3,  /* JSON 字符串值（已反转义） */
    CMDI_SRC_MULTIPART = 4, /* multipart/form-data 文本域 */
    CMDI_SRC_COOKIE = 5,  /* Cookie 值 */
    CMDI_SRC_HEADER = 6,  /* 非结构头部值（UA/Referer/X-Forwarded-For 等） */
    CMDI_SRC_BODY   = 7   /* 其它未分类报文体（整体） */
} cmdi_param_src_t;

typedef struct {
    uint32_t max_body;        /* 0 = 默认 256 KiB；报文体解析上限 */
    uint32_t max_params;      /* 0 = 默认 256；最多扫描的参数个数 */
    uint16_t warn_score;      /* 0 = 默认 40（LOW 及以上计 warn） */
    uint16_t block_score;     /* 0 = 默认 60（与自建语料评测阈值一致） */
    uint8_t  decode_layers;   /* 0 = 默认 2；URL 解码最大层数（1..3） */
    uint8_t  inspect_headers; /* 1 = 检查非结构头部（默认 1） */
    uint8_t  inspect_path;    /* 1 = 检查 URL 路径（默认 1） */
    uint8_t  _reserved;       /* 必须为 0 */
} cmdi_http_opts_t;

typedef struct {
    cmdi_level_t level;             /* 最高分参数的风险等级 */
    uint16_t     score;             /* 最高分（各参数 cmdi_eval 的 max） */
    uint8_t      blocked;           /* score >= block_score */
    uint8_t      warned;            /* score >= warn_score */
    uint8_t      truncated;         /* CMDI_HTTP_TRUNC_* / CMDI_HTTP_SKIP_* 位图 */
    uint8_t      decode_layers_used;/* 实际用到的最大解码层数 */
    uint32_t     params_total;      /* 提取到的参数总数（可能大于 scanned） */
    uint32_t     params_scanned;    /* 实际送入引擎的参数数 */
    uint32_t     hits_warn;         /* 达到 warn_score 的参数数 */
    uint32_t     hits_block;        /* 达到 block_score 的参数数 */
    cmdi_param_src_t top_source;    /* 最高分参数来源 */
    char         top_param[CMDI_HTTP_NAME_MAX]; /* 最高分参数名/头名（截断） */
    uint16_t     top_score;
    uint8_t      top_obfusc;
    uint16_t     top_syntax;
    char         top_cmd[32];       /* 最高分参数命中的命令名 */
    const char  *top_reason;        /* 最高分参数的原因（静态字符串，可为 NULL） */
} cmdi_http_result_t;

/* 填充默认选项（max_body=256KiB, max_params=256, warn=40, block=60, layers=2, 检查头与路径） */
CMDI_API void cmdi_http_opts_default(cmdi_http_opts_t *opts);

/* 检测一条完整逻辑 HTTP/1.x 请求。
 * 返回 CMDI_OK：已解析（包括 0 分无命中）；CMDI_ERR_ARG：参数非法；
 *      CMDI_ERR_HTTP：请求行/头部格式非法（out 已清零）。 */
CMDI_API cmdi_status_t cmdi_http_inspect(const cmdi_ruleset_t *rs, const char *req, size_t len,
                                         const cmdi_http_opts_t *opts, cmdi_http_result_t *out);

CMDI_API const char *cmdi_http_src_name(cmdi_param_src_t src);

/* ---- 报文头解析小工具（WAF 框架侧复用：适配层与参考服务共用同一实现） ---- */

/* 严格解析 Content-Length 值：1..18 位纯十进制数字；成功写 *out 并返回 true */
CMDI_API bool cmdi_http_content_length(const char *v, size_t vlen, size_t *out);

/* 查找头部块结束位置（CRLFCRLF 或 LFLF）；找到返回 true 并写 *head_len（含结束空行）。
 * 未找到（报文不完整）返回 false，调用方应继续读取。 */
CMDI_API bool cmdi_http_head_end(const char *buf, size_t len, size_t *head_len);

/* 解析请求行：输出 METHOD 与 request-target 切片（指向 head 内部，不复制、不改写）。
 * 请求行缺少方法或目标时返回 false。 */
CMDI_API bool cmdi_http_request_line(const char *head, size_t head_len,
                                     const char **method, size_t *method_len,
                                     const char **target, size_t *target_len);

/* 查找请求头（大小写不敏感，首个匹配；值去掉首尾空白）。name 为 C 字符串。
 * 找到返回 true 并输出指向 head 内部的值切片；否则返回 false。 */
CMDI_API bool cmdi_http_header(const char *head, size_t head_len, const char *name,
                               const char **val, size_t *val_len);

#ifdef __cplusplus
}
#endif

#endif /* CMDI_HTTP_H */
