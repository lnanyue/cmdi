/*
 * cmdi.h — 命令注入检测引擎 V3.5.2 公共 API（稳定接口，不含规则数据、协议层与 CLI）
 *
 * 职责边界：本库只检测“单条 shell 命令串”这一检测对象（纯命令检查）。
 *   HTTP 请求解析、URL/JSON/multipart 取参、协议解码、分块/压缩处理均不属于引擎库，
 *   属于调用方 WAF 框架（协议/上下文层）；参考适配层位于 waf/cmdi_http.h + libcmdi_http.a。
 *
 * 分层：
 *   cmdi_parser.c   词法 + 递归下降语法解析（Shell 文法子集 + cmd/PowerShell 方言；只产出事件，不计分）
 *   cmdi_engine.c   检测引擎（语义特征 + 参数定级 + 邻接链评分），不感知规则如何生成，无 IO、热路径零分配
 *   cmdi_ruleset.c  规则集：二进制规则包(Flat Blob v3)的加载、CRC/布局/特性位校验、命令查表
 *   cmdi_cli.c      独立命令行工具（仅链接上述静态库；不属于引擎库）
 *   waf/            WAF 框架适配层（HTTP/1.x 取参与解码参考实现，可选；不编入引擎库）
 *   service/        cmdi_wafd：基于引擎库 + 适配层的检测/拦截服务（独立可执行，参考集成形态）
 *   rules/          规则源文件（人维护的 YAML）-> tools/rulec.py 编译 -> 二进制 .blob（运行期加载）
 *
 * 线程模型：规则集对象 cmdi_ruleset_t 构建/加载后只读，可跨线程共享；
 *           cmdi_eval() 无全局可变状态、不分配堆内存，可任意并发调用；
 *           结果写入调用方提供的结构体。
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

#define CMDI_RULESET_MAGIC           0x32564D43u  /* "CMV2" */
#define CMDI_RULESET_FORMAT_VERSION  3u            /* v3：新增语法/方言特性开关与评分配置字段 */
#define CMDI_VERSION_STRING          "3.5.2"       /* 引擎库语义化版本（纯命令检测内核，不含协议层） */
#define CMDI_API_VERSION             4u            /* 公共 ABI 版本（cmdi.h 不兼容变更时递增） */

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

/* 规则集运行时信息 */
typedef struct {
    uint32_t format_version;
    uint32_t rule_count;
    uint32_t slot_count;
    uint32_t blob_size;   /* 整个规则包字节数 */
    uint32_t pool_size;   /* 字符串池字节数（含 NUL 填充） */
    uint32_t checksum;    /* 规则包 CRC32 */
} cmdi_minfo_t;

/* 状态码 */
typedef enum {
    CMDI_OK = 0,
    CMDI_ERR_ARG = 1,       /* 参数为空/非法 */
    CMDI_ERR_IO = 2,        /* 文件打开/读取失败 */
    CMDI_ERR_SIZE = 3,      /* 文件长度与头部 total_size 不符或过小 */
    CMDI_ERR_MAGIC = 4,     /* 魔数不符 */
    CMDI_ERR_VERSION = 5,   /* 规则包格式版本不支持 */
    CMDI_ERR_LAYOUT = 6,    /* 头部偏移/槽表/字符串池越界或非法 */
    CMDI_ERR_CHECKSUM = 7,  /* CRC32 不匹配 */
    CMDI_ERR_CONTENT = 8,   /* 槽表内容非法（哈希不符/非法字符/空槽数不符） */
    CMDI_ERR_ALLOC = 9,     /* 内存分配失败 */
    CMDI_ERR_HTTP = 10      /* 保留：上层协议适配器（waf/cmdi_http.h）的非法 HTTP 报文状态码 */
} cmdi_status_t;

/* 不透明规则集句柄（内部持有规则包副本，加载后可释放输入缓冲） */
typedef struct cmdi_ruleset cmdi_ruleset_t;

/* ---- 规则集生命周期（控制面，允许 malloc） ---- */

/* 从 .blob 规则包文件加载（读取 + 完整校验 + 拷贝，成功后不持有文件句柄） */
CMDI_API cmdi_status_t cmdi_ruleset_load_file(const char *path, cmdi_ruleset_t **out);

/* 从内存规则包加载（内部拷贝，调用方可在返回后释放 buf） */
CMDI_API cmdi_status_t cmdi_ruleset_load_memory(const void *buf, size_t len, cmdi_ruleset_t **out);

CMDI_API void cmdi_ruleset_free(cmdi_ruleset_t *rs);

/* 查询规则集信息（rs 非空） */
CMDI_API int cmdi_ruleset_info(const cmdi_ruleset_t *rs, cmdi_minfo_t *out);

/* ---- 热路径（零分配、无锁） ---- */

/* input 由调用方保证长度显式传入（按字节，不依赖 '\0' 结尾）；rs 可为 NULL（返回 NONE） */
CMDI_API void cmdi_eval(const cmdi_ruleset_t *rs, const char *input, size_t len, cmdi_result_t *out);

/* 辅助：名称字符串 */
CMDI_API const char *cmdi_level_name(cmdi_level_t level);
CMDI_API const char *cmdi_status_str(cmdi_status_t st);
CMDI_API const char *cmdi_version(void);      /* "3.5.2" */
CMDI_API uint32_t    cmdi_api_version(void);  /* 4 */

#ifdef __cplusplus
}
#endif

#endif /* CMDI_H */
