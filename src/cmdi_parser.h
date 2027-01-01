/*
 * cmdi_parser.h — V3 词法 + 递归下降语法解析器（仅语法/词法，不含语义与计分）
 *
 * 设计目标（ROADMAP Stage A1/A2）：
 *  - 按 Shell 文法消费输入：词法（引号/转义/展开/重定向/保留字）→ 递归下降（list → pipeline → simple command /
 *    subshell → list / command substitution → list），通过回调把“简单命令行 + 上下文”交给引擎评分；
 *  - 区分命令位置/参数位置/重定向目标/赋值前缀/保留字，修复“if…then…fi / for…do…done / A=1 cmd /
 *    function f() {} / case…esac 内命令被当成参数而漏检”等文法型漏报；
 *  - 支持方言要素：cmd 的 %VAR% / %VAR:~i,j% / !VAR!、单引号/双引号/ANSI-C $'…'（含八进制 \NNN）、
 *    反引号命令替换、$( ) 与 $(( ))、花括号展开词、行内注释、heredoc 体跳过；
 *  - 零 malloc：解析器状态全部在调用方栈上（约 2.8 KB），单次解析无持久堆分配；
 *  - 防失控：递归嵌套上限 CMP_MAX_DEPTH、扫描始终前进（线性时间）、超长单词按 CMDI_WBUF 截断但不中止；
 *  - 不静默截断命令序列：逐词流式回调给引擎，引擎状态恒定，不存在“前 N 个 Token 之后丢弃”的绕过面。
 */
#ifndef CMDI_PARSER_H
#define CMDI_PARSER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* 词标志（位图，随 on_word / on_redirect 传给引擎） */
#define CMP_WF_DQUOTE    (1u << 0)  /* 词内含双引号片段 */
#define CMP_WF_SQUOTE    (1u << 1)  /* 词内含单引号片段 */
#define CMP_WF_ANSI_C    (1u << 2)  /* $'...' ANSI-C 引号（已解码） */
#define CMP_WF_ESCAPE    (1u << 3)  /* 反斜杠 / cmd ^ 转义 */
#define CMP_WF_QSPLIT    (1u << 4)  /* 相邻引号或引号紧贴其它字符（c'a't / ca""t） */
#define CMP_WF_VAR       (1u << 5)  /* 词内含变量展开（$var/${}/%VAR%/$1/@ 等） */
#define CMP_WF_VAR_ONLY  (1u << 6)  /* 整词只有变量展开（无字面文本） */
#define CMP_WF_IFS       (1u << 7)  /* $IFS / ${IFS}：零长词，作词分隔并标记滥用 */
#define CMP_WF_LINE_CONT (1u << 8)  /* 反斜杠续行 */
#define CMP_WF_GLOB      (1u << 9)  /* 含 * ? [ */
#define CMP_WF_WINVAR    (1u << 10) /* %VAR% / %VAR:~i,j% / !VAR! */
#define CMP_WF_DELAYED   (1u << 11) /* !VAR! 延迟展开 */
#define CMP_WF_ASSIGN    (1u << 12) /* NAME=value 赋值前缀词 */
#define CMP_WF_ARITH     (1u << 13) /* 词涉及 $(( )) 算术展开 */
#define CMP_WF_QSPLIT2   (1u << 14) /* 词内 >=2 处引号拼接边界（强混淆证据） */
#define CMP_WF_ESC2      (1u << 15) /* 词内 >=2 个转义序列（强混淆证据） */

/* 词位置：命令位 / 参数位 */
enum { CMP_POS_CMD = 0, CMP_POS_ARG = 1 };

/* 重定向操作 */
enum {
    CMP_RD_NONE = 0,
    CMP_RD_OUT,        /* >   */
    CMP_RD_APPEND,     /* >>  */
    CMP_RD_IN,         /* <   */
    CMP_RD_HEREDOC,    /* <<  */
    CMP_RD_HERE_STR,   /* <<< */
    CMP_RD_DUP_OUT,    /* >&  */
    CMP_RD_DUP_IN,     /* <&  */
    CMP_RD_RW,         /* <>  */
    CMP_RD_CLOBBER,    /* >|  */
    CMP_RD_AND_OUT,    /* &>  */
    CMP_RD_AND_APPEND  /* &>> */
};

/* 语义回调：全部在解析过程中同步调用；text 仅在回调期间有效 */
typedef struct {
    void (*on_list_sep)(void *ctx, uint8_t kind);            /* kind: 0=; \n &  1=&& ||  2=关键字 */
    void (*on_pipe)(void *ctx);
    void (*on_sub_open)(void *ctx, uint8_t kind);            /* kind: 0=( 子壳  1=$()/` 命令替换 */
    void (*on_sub_close)(void *ctx, uint8_t kind);
    /* raw：含变量展开时词的原始文本（$NAME 保留），否则 NULL；用于变量常量传播 */
    void (*on_word)(void *ctx, const char *text, uint16_t len, uint16_t flags, uint8_t pos,
                    const char *raw, uint16_t rawlen);
    void (*on_redirect)(void *ctx, const char *text, uint16_t len, uint16_t flags, uint8_t op);
    void (*on_keyword)(void *ctx, const char *kw, uint16_t len);
    void (*on_assign)(void *ctx, const char *text, uint16_t len, uint16_t flags);
    void (*on_heredoc)(void *ctx, const char *text, size_t len); /* heredoc 体原始文本（到分隔行为止）；可为 NULL */
    void (*on_overflow)(void *ctx, uint8_t why);             /* 1=嵌套过深 */
} CmdiParserOps;

/*
 * 解析 src[0..len) 并触发回调。
 * depth: 调用方已有的嵌套深度（脚本串递归用）；解析器内部上限为 CMP_MAX_DEPTH。
 * 返回 true：完整消费；false：发生嵌套上溢（已通过 on_overflow 通知）。
 */
bool cmdi_parse(const char *src, size_t len, const CmdiParserOps *ops, void *ctx, int depth);

#endif /* CMDI_PARSER_H */
