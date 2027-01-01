/*
 * cmdi.h — 命令注入检测引擎 V4.0.0 公共 API（规则即代码，编译进引擎）
 *
 * 职责边界：本仓库只做命令注入检测引擎，只检测“单条待检查文本”这一对象（纯命令检查）。
 *   HTTP 请求解析、URL/JSON/multipart 取参、协议解码、分块/压缩处理等属调用方职责，
 *   不包含在本引擎库内。规则表（模块类别/基础分/参数权重/邻接矩阵）直接以 C 源码形式
 *   编译进引擎（src/cmdi_rules_data.c），无外部规则文件、无运行期加载器。
 *
 * 分层：
 *   cmdi_parser.c      词法 + 递归下降语法解析（Shell 文法子集 + cmd/PowerShell 方言；只产出事件，不计分）
 *   cmdi_engine.c      检测引擎（语义特征 + 参数定级 + 邻接链评分），无 IO、热路径零分配
 *   cmdi_rules_data.c  规则即代码：437 条命令规则表与评分配置（直接编译）
 *   cmdi_rules.c       规则表二分查找 + 引擎信息/版本接口
 *   cmdi_cli.c         独立命令行工具（仅链接引擎静态库；不属于引擎库）
 *   tests/selftest.tsv 自测用例数据（运行期读取，不内嵌源码）
 *
 * 线程模型：规则表与配置为只读常量；cmdi_eval() 无全局可变状态、不分配堆内存，
 *           可任意并发调用；结果写入调用方提供的结构体。
 */
#ifndef CMDI_H
#define CMDI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(__GNUC__) || defined(__clang__)
# define CMDI_API __attribute__((visibility("default")))
#else
# define CMDI_API
#endif

#define CMDI_VERSION_STRING          "4.0.0"       /* 引擎库语义化版本（规则即代码，纯命令检测内核） */
#define CMDI_API_VERSION             5u            /* 公共 ABI 版本（cmdi.h 不兼容变更时递增） */

/* 语法/特征命中位图（cmdi_result_t.syntax） */
#define CMDI_SYN_KEYWORD      (1u << 0)  /* 复合语句保留字（if/then/do/case/function/{ } 等） */
#define CMDI_SYN_ASSIGN       (1u << 1)  /* 赋值前缀词 NAME=value（不占命令位） */
#define CMDI_SYN_ANSI_DECODE  (1u << 2)  /* 命令名经 $'...' / 转义解码还原 */
#define CMDI_SYN_VAR_SPLICE   (1u << 3)  /* 命令名由变量拼接（c${x}at / c%x%at）还原 */
#define CMDI_SYN_VAR_CMD      (1u << 4)  /* 命令位为变量（$CMD / %COMSPEC%）且带敏感参数 */
#define CMDI_SYN_WIN_VAR      (1u << 5)  /* %VAR% / %VAR:~i,j% / !VAR! 出现 */
#define CMDI_SYN_BASE64       (1u << 6)  /* -enc / EncodedCommand 载荷已解码并递归检测 */
#define CMDI_SYN_DECODE_DEPTH (1u << 7)  /* 载荷解码达到深度上限 */
#define CMDI_SYN_UNKNOWN_CMD  (1u << 8)  /* 规则表外命令 + 敏感实参证据（通用语义补盲） */
#define CMDI_SYN_ESCAPE_DECODE (1u << 9) /* 反斜杠转义构造（printf '\NNN' / echo -e "\xHH"）还原后命中 */
#define CMDI_SYN_VAR_EXPAND   (1u << 10) /* 变量常量传播还原（a=cat; $a → cat） */
#define CMDI_SYN_HEX_DECODE   (1u << 11) /* 管道字面量经十六进制解码器（xxd -r）还原后命中 */

/* 风险等级 */
typedef enum {
    CMDI_LVL_NONE     = 0,
    CMDI_LVL_LOW      = 1,  /* 1..59   仅记录特征，不拦截 */
    CMDI_LVL_MEDIUM   = 2,  /* 60..99  默认告警阈值 */
    CMDI_LVL_HIGH     = 3,  /* 100..149 可拦截 */
    CMDI_LVL_CRITICAL = 4   /* >=150 或 >=100 且带混淆标记 */
} cmdi_level_t;

/* 检测结果（写入调用方栈变量；reason 为静态字符串，matched_cmd 为内联副本） */
typedef struct {
    cmdi_level_t level;
    uint16_t     score;
    uint8_t      obfusc;          /* OBF_* 位图：引号拆分/转义/续行/ANSI-C/IFS/花括号… */
    uint8_t      matched_category;/* 命中命令所属函数类别 (0..15) */
    const char  *reason;          /* 静态字符串；未命中为 NULL */
    char         matched_cmd[32];
    uint16_t     syntax;          /* CMDI_SYN_* 位图：本次命中触发的语法/方言特征 */
} cmdi_result_t;

/* 引擎信息（规则即代码：规则条数 / 编译进二进制的规则表字节数） */
typedef struct {
    uint32_t rule_count;
    uint32_t table_size;
} cmdi_minfo_t;

/* ---- 引擎接口（无全局可变状态、无锁、热路径零分配） ---- */

/* 对单条待检查文本求值；input 长度由调用方显式传入（按字节，不依赖 '\0' 结尾） */
CMDI_API void cmdi_eval(const char *input, size_t len, cmdi_result_t *out);

/* 查询引擎信息（规则条数/规则表大小）；out 允许为 NULL */
CMDI_API void cmdi_info(cmdi_minfo_t *out);

/* 辅助：名称字符串 */
CMDI_API const char *cmdi_level_name(cmdi_level_t level);
CMDI_API const char *cmdi_version(void);      /* "4.0.0" */
CMDI_API uint32_t    cmdi_api_version(void);  /* 5 */

#ifdef __cplusplus
}
#endif

#endif /* CMDI_H */
