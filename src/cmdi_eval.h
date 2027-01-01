/*
 * cmdi_eval.h — 引擎内部共享契约（私有头，不对外安装）
 *
 * 仅由 cmdi_engine.c / cmdi_classify.c / cmdi_decode.c 三个实现文件包含：
 *   EvalState（求值状态）、热路径内联小工具、跨模块的词分类与解码原语声明。
 */
#ifndef CMDI_EVAL_H
#define CMDI_EVAL_H

#include <ctype.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "cmdi_internal.h"
#include "cmdi_parser.h"

/* ==================== 流式语义事实层（V4：命令级摘要，零分配） ==================== */
/* 实参语义事实位图：同一命令的多个实参协同判定（不再只取单档 max_tier） */
#define FACT_URL          (1u << 0)  /* 实参含 URL/IP */
#define FACT_URL_EXEC     (1u << 1)  /* URL 以可执行/脚本扩展名结尾 */
#define FACT_PATH_SYS     (1u << 2)  /* 系统敏感路径 */
#define FACT_PATH_TMP     (1u << 3)  /* 临时可写路径（/tmp /var/tmp /dev/shm） */
#define FACT_SCRIPT_OPT   (1u << 4)  /* 高危执行开关（-c/-e/-r/--decode /c /k 等） */
#define FACT_VAR          (1u << 5)  /* 变量展开实参 */
#define FACT_GLOB         (1u << 6)  /* 路径通配 */

/* 命令能力位图（由规则类别派生，blob v3 无需改动） */
#define CAP_NET_DL        (1u << 0)  /* 外联/下载（net 类） */
#define CAP_FILE_WRITE    (1u << 1)  /* 写入/落地（write 类） */
#define CAP_EXEC_SINK     (1u << 2)  /* 解释器/执行包装（interp/exec 类） */
#define CAP_DESTROY       (1u << 3)  /* 破坏（destroy 类） */
#define CAP_DECODE        (1u << 4)  /* 解码（decode 类） */

/* 栈上短变量常量表：8 槽 FIFO，名称 ≤15、字面量值 ≤47（零堆分配） */
#define CMDI_VAR_SLOTS    8
#define CMDI_VAR_NAME_MAX 16
#define CMDI_VAR_VAL_MAX  48

/* 管道字面量解码器（V3.5.1）：命令潜在能力 dec_cmd + 已确认解码方式 pipe_dec */
#define DEC_CMD_NONE    0
#define DEC_CMD_BASE64  1  /* base64（选项簇含 d/D，排除文件入参） */
#define DEC_CMD_XXD     2  /* xxd（-r 反解十六进制） */
#define DEC_CMD_OPENSSL 3  /* openssl（-d + -base64/-a / base64 子命令） */
#define DEC_CMD_INTERP  4  /* 解释器内联脚本读 stdin 并 base64 解码 */
#define PIPE_DEC_NONE   0
#define PIPE_DEC_B64    1
#define PIPE_DEC_HEX    2

#define CMDI_PFMT_MAX   96 /* printf 格式串缓冲（超长格式退化为原样输出） */

static inline uint8_t caps_of_cat(uint8_t cat) {
    switch (cat) {
        case CAT_NET_OUT:     return CAP_NET_DL;
        case CAT_WRITE_PRIV:  return CAP_FILE_WRITE;
        case CAT_EXEC_INTERP:
        case CAT_EXEC_DIRECT: return CAP_EXEC_SINK;
        case CAT_DESTROY:     return CAP_DESTROY;
        case CAT_DECODE:      return CAP_DECODE;
        default:              return 0;
    }
}

/* ==================== 求值状态 ==================== */
typedef struct {
    const cmdi_ruleset_t *rs;
    const CmdiHeader     *hdr;
    cmdi_result_t        *out;

    bool     has_escapement;  /* 输入出现 ; | & $ ` ( ) < > 即关闭局部抑制 */
    uint8_t  global_obf;
    bool     depth_overflow;
    bool     sole_input;      /* 整段输入为单个裸词（判定“整体即命令”的独立折扣豁免） */
    int      depth;           /* 嵌套脚本串深度 */
    int      decode_depth;    /* -enc 载荷解码递归深度 */

    bool     escaped;         /* 已过分隔符/子壳/关键字，处于命令上下文 */
    bool     glob_cmd;        /* 未知命令为路径前缀通配（/bin/c?t）：按已混淆上下文结算实参证据 */

    uint8_t  prev_cat;
    const CmdiSlot *cur_cmd;
    uint8_t  cur_cat;
    uint16_t cur_base;
    uint8_t  max_tier;
    bool     var_cmd;         /* 命令位为纯变量（$VAR / %COMSPEC%），等参数证据 */
    bool     cur_unknown;     /* 命令位不在规则表：靠敏感实参证据结算（未知命令盲区补强） */
    bool     unk_name_ok;     /* 未知命令名“像命令名”（排除配置键/代码路径/标记符号） */
    uint8_t  unk_tier;        /* 未知命令已积累的最高敏感实参档位（0..3） */
    bool     unk_script_next; /* 未知命令遇到 -c/-e/--command 等脚本开关，下一非选项参数按脚本串递归 */
    char     unk_name[32];    /* 未知命令名副本（用于结果 matched_cmd） */
    uint8_t  unk_name_len;

    uint8_t  pending_arg_types[4];
    uint8_t  pending_arg_cnt;
    uint8_t  pending_tier_floor;
    bool     pending_script;  /* 下一个非选项参数是脚本/命令串 */
    bool     pending_decode;  /* 下一个非选项参数是 -enc 编码载荷 */

    uint16_t syntax;          /* CMDI_SYN_* 汇总 */
    uint8_t  sub_depth;       /* 当前处于“有效上下文内”的 $()/` 命令替换层数 */
    bool     seen_word;       /* 本层是否已出现过任意词（用于识别“整段即替换”） */

    /* ---- 流式语义事实层（V4：定长栈摘要，零 malloc） ---- */
    uint8_t  cmd_caps;        /* 当前命令 CAP_* 能力位图（由规则类别派生） */
    uint16_t arg_facts;       /* 当前命令聚合的 FACT_* 实参事实 */
    bool     cur_producer;    /* echo/printf：字面量参数写入管道输出 */
    bool     cur_printf;      /* 当前生产者为 printf（走格式串渲染） */
    bool     cur_has_script;  /* 已消费显式脚本参数（不再把管道字面量当脚本） */
    uint8_t  dec_cmd;         /* 当前命令潜在解码器 DEC_CMD_* */
    uint8_t  pipe_dec;        /* 已确认的管道解码方式 PIPE_DEC_* */
    uint8_t  openssl_flags;   /* openssl 解码开关累积：bit0 -d，bit1 base64 模式 */
    bool     dec_file_in;     /* 解码器带文件入参：不读管道 stdin */
    bool     dec_expect_val;  /* 上一选项（-w/-c/-in 等）期待值参数 */
    bool     pfmt_set;        /* printf 格式串已记录 */
    bool     pfmt_on;         /* printf 格式串含转换符，等待参数填充 */
    uint8_t  pfmt_len;        /* printf 格式串长度 */
    uint8_t  pfmt_pos;        /* printf 格式串当前游标 */
    char     pfmt[CMDI_PFMT_MAX];
    uint16_t pipe_in_len;     /* 上一条管道命令产出的字面量长度（0 无） */
    uint16_t pipe_out_len;    /* 当前命令写入管道的字面量长度 */
    char     pipe_lit[CMDI_WBUF]; /* 管道字面量缓冲（输入/输出复用） */
    uint8_t  var_cnt;         /* 栈上短变量表已用槽数 */
    uint8_t  var_next;        /* 表满后的 FIFO 覆盖游标 */
    struct {
        char    name[CMDI_VAR_NAME_MAX];
        char    val[CMDI_VAR_VAL_MAX];
        uint8_t nlen;
        uint8_t vlen;
    } vars[CMDI_VAR_SLOTS];
} EvalState;

/* ==================== 热路径内联小工具 ==================== */
/* lower_ch 等字节工具统一见 cmdi_util.h（cmdi_ascii_lower / cmdi_hexval / cmdi_b64val） */

static inline uint8_t tier_of(const CmdiSlot *slot, uint8_t atype) {
    return (uint8_t)((slot->arg_2bit >> (atype * 2)) & 0x3u);
}

static inline uint8_t redir_tier_floor(uint8_t atype) {
    switch (atype) {
        case ARG_PATH_SYS: return 3;
        case ARG_URL_IP: case ARG_VAR_EXP: return 2;
        case ARG_GLOB: return 1;
        default: return 0;
    }
}

/* ==================== 词标志 → 混淆位图 ==================== */
static inline uint8_t word_obf(uint16_t flags) {
    uint8_t o = 0;
    if (flags & CMP_WF_QSPLIT)    o |= OBF_QUOTE_SPLIT;
    if (flags & CMP_WF_LINE_CONT) o |= OBF_LINE_CONT;
    if (flags & CMP_WF_ESCAPE)    o |= OBF_ESCAPE;
    if (flags & CMP_WF_ANSI_C)    o |= OBF_ANSI_C;
    return o;
}

/* ==================== 跨模块共享名称表（定义于 cmdi_classify.c） ==================== */
/* 代码执行原语名称（system/popen/shell_exec/passthru/proc_open）：方法式调用识别与
 * 首参脚本串识别共用同一份；bare=true 表示裸函数名也识别（system/popen 仅识别点分形式） */
#define CMDI_EXEC_SINK_COUNT 5
typedef struct {
    const char *name;
    bool bare;
} CmdiExecSinkName;
extern const CmdiExecSinkName CMDI_EXEC_SINKS[CMDI_EXEC_SINK_COUNT];

/* ==================== 词分类（cmdi_classify.c） ==================== */
bool     normalize_cmd(const char *w, uint16_t len, char *out, size_t cap, size_t *out_len);
uint8_t  classify_arg(const char *w, uint16_t len, uint8_t is_var);
bool     unknown_name_ok(const char *w, uint16_t len);
uint8_t  unknown_arg_tier(const char *w, uint16_t len, uint8_t atype);
uint8_t  arg_tier_floor(const char *w, uint16_t len, uint8_t atype);
bool     is_locally_suppressed(const char *w, uint16_t len, const EvalState *st, uint8_t wobf);
bool     is_script_opt(const char *w, uint16_t len);
bool     is_powershell_encoded_opt(const char *w, uint16_t len);
bool     is_code_exec_sink(const char *w, uint16_t len);
bool     inline_b64_hint(const char *w, uint16_t len);
bool     url_has_exec_ext(const char *w, uint16_t len);

/* ==================== 解码与转义扫描（cmdi_decode.c） ==================== */
bool   scan_has_escapement(const char *s, size_t len);
size_t decode_backslash_escapes(const char *w, uint16_t len, char *out, size_t cap);
size_t unescape_simple(const char *w, uint16_t len, char *out, size_t cap);
size_t b64_decode_text(const char *in, uint16_t len, char *out, size_t cap);
size_t hex_decode_text(const char *in, uint16_t len, char *out, size_t cap);

#endif /* CMDI_EVAL_H */
