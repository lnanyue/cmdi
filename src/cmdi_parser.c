/*
 * cmdi_parser.c — V3 词法 + 递归下降语法解析（只做语法/词法，全部语义在 cmdi_engine.c）
 *
 * 文法（检测所需子集，递归下降 + 词法状态机）：
 *   script      := list EOF
 *   list        := pipeline ( (';' | '\n' | '&' | '&&' | '||' | keyword) pipeline )*
 *   pipeline    := simple ( '|' simple )*
 *   simple      := ( assign | redir )* word ( arg | redir )*
 *   subshell    := '(' list ')'            ; cmdsub := '$(' list ')' / '`' list '`'
 *   嵌套脚本由调用方递归调用 cmdi_parse；本文件内仅对同一输入的 ( ) / $( ) 递归。
 *
 * 关键性质：
 *   - 每个简单命令逐词回调，引擎状态恒定；不存在节点池/Token 数上限导致的静默截断；
 *   - 词法解码在栈上缓冲（CMDI_WBUF），超长单词按上限截断但不中止整个扫描；
 *   - 帧栈（引号/子壳/命令替换）上限 CMP_MAX_FRAMES，解析递归上限 CMP_MAX_DEPTH，超限通知 on_overflow；
 *   - 全程零堆分配。
 */
#include <ctype.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "cmdi_internal.h"
#include "cmdi_parser.h"

#define CMP_MAX_FRAMES 16
#define CMP_MAX_DEPTH  16

enum {
    TK_EOF = 0,
    TK_WORD,
    TK_SEP,        /* op: 0=; \n &  1=&& || */
    TK_PIPE,
    TK_LPAREN,
    TK_RPAREN,
    TK_SUB_OPEN,   /* $( 或 ` 进入子脚本 */
    TK_SUB_CLOSE,  /* ) 或 ` 退出子脚本 */
    TK_REDIR,      /* op: CMP_RD_* */
    TK_OVERFLOW
};

enum { FR_PAREN = 0, FR_SUB = 1, FR_BT = 2 };

/* 轻量 token 视图：词文本指向 P.slots 槽位（环），避免大结构逐 token 拷贝 */
typedef struct {
    uint8_t     kind;
    uint8_t     op;
    uint16_t    len;
    uint16_t    flags;
    const char *w;
    const char *raw;      /* 含变量时的原始词文本（$NAME 保留），否则 NULL */
    uint16_t    rawlen;
} Tok;

typedef struct {
    const CmdiParserOps *ops;
    void            *ctx;
    const char      *s;
    size_t           len;
    size_t           pos;

    uint8_t          mode;                    /* 0=normal 1=double-quote */
    struct { uint8_t ret; uint8_t kind; } fr[CMP_MAX_FRAMES];
    int              sp;
    int              depth;
    bool             overflow;

    char             wb[CMDI_WBUF];             /* 词法累积缓冲（去变量骨架） */
    char             rawb[CMDI_WBUF];           /* 原始词文本（保留 $NAME 原文） */
    uint16_t         wl;
    uint16_t         rawl;
    uint16_t         wf;
    uint16_t         qs_n;                      /* 当前词引号拼接边界计数 */
    uint16_t         esc_n;                     /* 当前词转义序列计数 */

    char             slots[4][CMDI_WBUF];        /* 词 token 文本槽位环（最多 3 个并存） */
    uint8_t          wslot;
    char             rslots[4][CMDI_WBUF];       /* 变量词原文槽位环 */
    uint8_t          rwslot;

    Tok              unget[2];
    int              nunget;
    Tok              pend;
    bool             has_pend;

    char             hd[64];                  /* heredoc 分隔符 */
    uint16_t         hd_len;
    bool             hd_active;
    size_t           hd_resume;               /* heredoc 体结束后恢复扫描的位置 */
} P;

/* ==================== 词法小工具 ==================== */
static inline void set_tok(Tok *t, uint8_t kind, uint8_t op, const char *txt, uint16_t tl, uint16_t tf) {
    t->kind = kind; t->op = op; t->len = tl; t->flags = tf; t->w = txt;
    t->raw = NULL; t->rawlen = 0;
}

static inline void set_pend(P *p, uint8_t kind, uint8_t op) {
    set_tok(&p->pend, kind, op, NULL, 0, 0);
    p->has_pend = true;
}

/* 普通词字符（无需转义/展开/标志处理，可成段快扫）：查表 1 次代替多分支 */
static const unsigned char PLAIN_TBL[256] = {
    ['0' ... '9'] = 1, ['A' ... 'Z'] = 1, ['a' ... 'z'] = 1,
    ['/'] = 1, ['.'] = 1, ['-'] = 1, ['_'] = 1, [':'] = 1,
    [','] = 1, ['+'] = 1, ['~'] = 1, ['@'] = 1
};

static void wpush(P *p, char c) {
    if (p->wl < CMDI_WBUF - 1) p->wb[p->wl++] = c;
    if (p->rawl < CMDI_WBUF - 4) p->rawb[p->rawl++] = c;
}

static bool w_digits(const char *b, uint16_t n) {
    if (n == 0) return false;
    for (uint16_t i = 0; i < n; i++) if (b[i] < '0' || b[i] > '9') return false;
    return true;
}

static bool w_is_ident(const char *b, uint16_t n) {
    if (n == 0) return false;
    if (!(isalpha((unsigned char)b[0]) || b[0] == '_')) return false;
    for (uint16_t i = 1; i < n; i++)
        if (!(isalnum((unsigned char)b[i]) || b[i] == '_')) return false;
    return true;
}

/* 与旧实现一致：这些字符是词/控制边界，不属于词内紧贴字符 */
static bool is_attach(char c) {
    return !(c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ';' || c == '|' ||
             c == '&' || c == '(' || c == ')' || c == '<' || c == '>' || c == '`');
}

static bool has_word(const P *p) {
    return p->wl > 0 || (p->wf & CMP_WF_VAR) != 0;
}

static inline void note_qsplit(P *p) {
    p->wf |= CMP_WF_QSPLIT;
    if (p->qs_n < 0xFFFFu) p->qs_n++;
}

static inline void note_escape(P *p) {
    p->wf |= CMP_WF_ESCAPE;
    if (p->esc_n < 0xFFFFu) p->esc_n++;
}

static bool emit_word(P *p, Tok *t) {
    if (!has_word(p)) { p->qs_n = 0; p->esc_n = 0; return false; }
    uint16_t fl = p->wf;
    if (p->qs_n >= 2)  fl |= CMP_WF_QSPLIT2;
    if (p->esc_n >= 2) fl |= CMP_WF_ESC2;
    if (p->wl == 0 && (fl & CMP_WF_VAR)) fl |= CMP_WF_VAR_ONLY;
    uint8_t idx = p->wslot;
    char *slot = p->slots[idx];
    p->wslot = (uint8_t)((idx + 1u) & 3u);
    if (p->wl) memcpy(slot, p->wb, p->wl);
    t->kind = TK_WORD; t->op = 0; t->len = p->wl; t->flags = fl; t->w = slot;
    t->raw = NULL; t->rawlen = 0;
    if ((fl & CMP_WF_VAR) && p->rawl > 0) {
        uint8_t ridx = p->rwslot;
        char *rs = p->rslots[ridx];
        p->rwslot = (uint8_t)((ridx + 1u) & 3u);
        memcpy(rs, p->rawb, p->rawl);
        t->raw = rs; t->rawlen = p->rawl;
    }
    p->wl = 0; p->rawl = 0; p->wf = 0; p->qs_n = 0; p->esc_n = 0;
    return true;
}

/* 若当前有词则先返回词，再挂起一个控制 token；否则直接返回控制 token */
static void word_then(P *p, Tok *t, uint8_t nk, uint8_t nop) {
    if (emit_word(p, t)) { set_pend(p, nk, nop); return; }
    set_tok(t, nk, nop, NULL, 0, 0);
}

static bool has_later_bt(const P *p) {
    for (size_t i = p->pos + 1; i < p->len; i++) {
        char c = p->s[i];
        if (c == '`') return true;
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ';' || c == '|' ||
            c == '&' || c == '(' || c == ')' || c == '<' || c == '>') return false;
    }
    return false;
}

/* 读取 ${...}：返回 1 表示已消费 */
static int scan_brace_var(P *p, bool *is_ifs) {
    size_t i = p->pos;
    size_t j = i + 2;
    int depth = 1;
    while (j < p->len) {
        if (p->s[j] == '{') depth++;
        else if (p->s[j] == '}') { depth--; if (depth == 0) break; }
        j++;
    }
    if (j >= p->len) return 0;
    if (j == i + 5 && memcmp(p->s + i + 2, "IFS", 3) == 0) *is_ifs = true;
    p->pos = j + 1;
    return 1;
}

/* 读取 $name：返回 1 表示已消费 */
static int scan_name_var(P *p, bool *is_ifs) {
    size_t i = p->pos;
    size_t j = i + 2;
    while (j < p->len && (isalnum((unsigned char)p->s[j]) || p->s[j] == '_')) j++;
    if (j == i + 4 && memcmp(p->s + i + 1, "IFS", 3) == 0) *is_ifs = true;
    p->pos = j;
    return 1;
}

/* 读取 ${...} 或 $name / $1 / $@ 等变量；返回 1 表示已消费，*is_ifs 表示 IFS */
static int scan_dollar_var(P *p, bool *is_ifs) {
    *is_ifs = false;
    if (p->pos + 1 >= p->len) return 0;
    char e = p->s[p->pos + 1];
    if (e == '{') return scan_brace_var(p, is_ifs);
    if (isalpha((unsigned char)e) || e == '_') return scan_name_var(p, is_ifs);
    if (isdigit((unsigned char)e) || (e != '\0' && strchr("@*#?$!-", e))) {
        p->pos += 2;
        return 1;
    }
    return 0;
}

/* ANSI-C 引号内 \xHH 转义；返回 true 表示已消费 */
static bool ansi_hex(P *p) {
    char e = p->s[p->pos + 1];
    if (e != 'x' && e != 'X') return false;
    size_t j = p->pos + 2;
    int val = 0, nd = 0;
    while (j < p->len && nd < 2 && isxdigit((unsigned char)p->s[j])) {
        val = val * 16 + cmdi_hexval(p->s[j]); j++; nd++;
    }
    if (nd == 0) return false;
    wpush(p, (char)val);
    p->pos = j;
    return true;
}

/* ANSI-C 引号内 \NNN 八进制转义；返回 true 表示已消费 */
static bool ansi_oct(P *p) {
    char e = p->s[p->pos + 1];
    if (e < '0' || e > '7') return false;
    size_t j = p->pos + 1;
    int val = 0, nd = 0;
    while (j < p->len && nd < 3 && p->s[j] >= '0' && p->s[j] <= '7') {
        val = val * 8 + (p->s[j] - '0'); j++; nd++;
    }
    wpush(p, (char)(val & 0xFF));
    p->pos = j;
    return true;
}

/* ANSI-C 单字符转义表 */
static char ansi_esc_char(char e) {
    switch (e) {
        case 'n': return '\n';
        case 'r': return '\r';
        case 't': return '\t';
        case 'a': return '\a';
        case 'b': return '\b';
        case 'f': return '\f';
        case 'v': return '\v';
        case 'e': case 'E': return 0x1B;
        case '\\': return '\\';
        case '\'': return '\'';
        case '"': return '"';
        case '?': return '?';
        default: return e;
    }
}

/* ANSI-C 引号内容：$'...' 内解码（hex / 八进制 / 常见控制转义） */
static void parse_ansi_c(P *p) {
    while (p->pos < p->len) {
        char c = p->s[p->pos];
        if (c == '\'') { p->pos++; return; }
        if (c == '\\' && p->pos + 1 < p->len) {
            if (!ansi_hex(p) && !ansi_oct(p)) {
                wpush(p, ansi_esc_char(p->s[p->pos + 1]));
                p->pos += 2;
            }
            continue;
        }
        wpush(p, c);
        p->pos++;
    }
}

/* ==================== heredoc 体定位与捕获 ==================== */
/* 在重定向目标词处立即定位 heredoc 体（到分隔行为止）：回调给引擎（引擎仅在宿主命令为
 * 解释器时把体当脚本递归，`cat <<EOF` 等数据体不参与命令解析）；下一次词法调用直接跳到体后。
 * 仅在“目标词位于行尾”时启用；行内后续还有命令的 heredoc 不在本子集处理。 */
static bool heredoc_rest_empty(const P *p) {
    size_t i = p->pos;
    while (i < p->len && (p->s[i] == ' ' || p->s[i] == '\t' || p->s[i] == '\r')) i++;
    return i >= p->len || p->s[i] == '\n';
}

/* 定位 heredoc 体起始（行尾换行已消费，或目标词在行尾） */
static size_t heredoc_body_start(P *p) {
    size_t i = p->pos;
    while (i < p->len && p->s[i] != '\n') i++;
    return (i < p->len) ? i + 1 : p->len;
}

/* 扫描 heredoc 体到分隔行；返回体后恢复位置，*body_end 返回值分隔行起点 */
static size_t heredoc_scan(const P *p, size_t start, size_t *body_end) {
    size_t q = start;
    size_t end = start;
    while (q < p->len) {
        size_t ls = q;
        while (q < p->len && p->s[q] != '\n') q++;
        size_t le = q;
        if (le > ls && p->s[le - 1] == '\r') le--;
        if (le - ls == p->hd_len && memcmp(p->s + ls, p->hd, p->hd_len) == 0) {
            *body_end = ls;
            return (q < p->len) ? q + 1 : q;
        }
        if (q < p->len) q++;
        end = q;
    }
    *body_end = end;
    return q;
}

static void arm_heredoc(P *p, const Tok *delim) {
    if (delim->len == 0 || delim->len >= sizeof p->hd) return;
    size_t body_start;
    if (p->pos > 0 && p->s[p->pos - 1] == '\n') {
        body_start = p->pos; /* 行尾换行已被词法消费（目标词是行尾词） */
    } else {
        if (!heredoc_rest_empty(p)) return; /* 行内后续还有命令：不在本子集处理 */
        body_start = heredoc_body_start(p);
    }
    memcpy(p->hd, delim->w, delim->len);
    p->hd_len = delim->len;

    size_t body_end;
    p->hd_resume = heredoc_scan(p, body_start, &body_end);
    if (p->ops->on_heredoc && body_end > body_start)
        p->ops->on_heredoc(p->ctx, p->s + body_start, body_end - body_start);
    p->hd_active = true;
}

/* ==================== 词法：取下一个 token ==================== */
static void fail_overflow(P *p, Tok *t) {
    p->overflow = true;
    set_tok(t, TK_OVERFLOW, 0, NULL, 0, 0);
}

/* 压入子脚本帧；栈满则产出 OVERFLOW token 并返回 false */
static bool lex_push_sub(P *p, Tok *t, uint8_t kind, uint8_t ret) {
    if (p->sp >= CMP_MAX_FRAMES) { fail_overflow(p, t); return false; }
    p->fr[p->sp].ret = ret;
    p->fr[p->sp].kind = kind;
    p->sp++;
    return true;
}

/* 进入 $( 子脚本：返回 true 表示已产出 token（SUB_OPEN / OVERFLOW） */
static bool lex_paren_sub(P *p, Tok *t, uint8_t ret) {
    if (!lex_push_sub(p, t, FR_SUB, ret)) return true;
    p->mode = 0;
    p->pos += 2;
    if (emit_word(p, t)) { set_pend(p, TK_SUB_OPEN, 0); return true; }
    set_tok(t, TK_SUB_OPEN, 0, NULL, 0, 0);
    return true;
}

/* 进入反引号子脚本 */
static bool lex_bt_open(P *p, Tok *t, uint8_t ret) {
    if (!lex_push_sub(p, t, FR_BT, ret)) return true;
    p->mode = 0;
    p->pos++;
    if (emit_word(p, t)) { set_pend(p, TK_SUB_OPEN, 0); return true; }
    set_tok(t, TK_SUB_OPEN, 0, NULL, 0, 0);
    return true;
}

static void lex_raw_append(P *p, size_t vs) {
    for (size_t k = vs; k < p->pos && p->rawl < CMDI_WBUF - 4; k++)
        p->rawb[p->rawl++] = p->s[k];
}

/* 变量扫描公共体（双引号/普通模式）：返回 true 表示产出 IFS 分割 token */
static bool lex_dollar_var(P *p, Tok *t, bool in_dq) {
    bool is_ifs = false;
    size_t vs = p->pos;
    if (!scan_dollar_var(p, &is_ifs)) { wpush(p, '$'); p->pos++; return false; }
    lex_raw_append(p, vs);
    if (in_dq) { p->wf |= CMP_WF_VAR; return false; }
    if (is_ifs) {
        Tok ifs;
        set_tok(&ifs, TK_WORD, 0, NULL, 0, CMP_WF_IFS);
        if (emit_word(p, t)) { p->pend = ifs; p->has_pend = true; return true; }
        *t = ifs;
        return true;
    }
    p->wf |= CMP_WF_VAR;
    return false;
}

/* 双引号内反斜杠转义与续行 */
static void lex_dq_escape(P *p) {
    if (p->pos + 1 < p->len) {
        char e = p->s[p->pos + 1];
        if (e == '\n') { p->wf |= CMP_WF_LINE_CONT; p->pos += 2; return; }
        if (e == '\r' && p->pos + 2 < p->len && p->s[p->pos + 2] == '\n') {
            p->wf |= CMP_WF_LINE_CONT; p->pos += 3; return;
        }
        if (e == '"' || e == '$' || e == '`' || e == '\\') {
            note_escape(p); wpush(p, e); p->pos += 2; return;
        }
    }
    wpush(p, '\\'); p->pos++;
}

/* 双引号内部：返回 true 表示产出 token */
static bool lex_dquote(P *p, Tok *t) {
    char c = p->s[p->pos];
    if (c == '"') {
        p->mode = 0; p->pos++;
        if (p->pos < p->len && is_attach(p->s[p->pos])) note_qsplit(p);
        return false;
    }
    if (c == '\\') { lex_dq_escape(p); return false; }
    if (c == '`') return lex_bt_open(p, t, 1);
    if (c == '$') {
        if (p->pos + 1 < p->len && p->s[p->pos + 1] == '(') return lex_paren_sub(p, t, 1);
        return lex_dollar_var(p, t, true);
    }
    wpush(p, c);
    p->pos++;
    return false;
}

/* 普通词字符快路径：成段搬入词缓冲 */
static void lex_plain_run(P *p) {
    uint16_t wl = p->wl;
    size_t pos = p->pos, n = p->len;
    const char *sp = p->s;
    do {
        if (wl < CMDI_WBUF - 1) p->wb[wl++] = sp[pos];
        pos++;
    } while (pos < n && PLAIN_TBL[(unsigned char)sp[pos]]);
    p->wl = wl;
    p->pos = pos;
}

static bool lex_space(P *p, Tok *t) {
    p->pos++;
    return emit_word(p, t);
}

static bool lex_newline(P *p, Tok *t) {
    p->pos++;
    word_then(p, t, TK_SEP, 0);
    return true;
}

static bool lex_semicolon(P *p, Tok *t) {
    p->pos++;
    if (p->pos < p->len && p->s[p->pos] == ';') {
        p->pos++;
        if (p->pos < p->len && p->s[p->pos] == '&') p->pos++;
    } else if (p->pos < p->len && p->s[p->pos] == '&') {
        p->pos++;
    }
    word_then(p, t, TK_SEP, 0);
    return true;
}

static bool lex_amp(P *p, Tok *t) {
    if (p->pos + 1 < p->len && p->s[p->pos + 1] == '&') {
        p->pos += 2;
        word_then(p, t, TK_SEP, 1);
        return true;
    }
    if (p->pos + 1 < p->len && p->s[p->pos + 1] == '>') {
        uint8_t op = CMP_RD_AND_OUT;
        p->pos += 2;
        if (p->pos < p->len && p->s[p->pos] == '>') { op = CMP_RD_AND_APPEND; p->pos++; }
        word_then(p, t, TK_REDIR, op);
        return true;
    }
    p->pos++;
    word_then(p, t, TK_SEP, 0);
    return true;
}

static bool lex_bar(P *p, Tok *t) {
    if (p->pos + 1 < p->len && p->s[p->pos + 1] == '|') {
        p->pos += 2;
        word_then(p, t, TK_SEP, 1);
        return true;
    }
    p->pos++;
    if (p->pos < p->len && p->s[p->pos] == '&') p->pos++;
    word_then(p, t, TK_PIPE, 0);
    return true;
}

static uint8_t lex_redir_out(P *p) {
    p->pos++;
    if (p->pos < p->len && p->s[p->pos] == '>') { p->pos++; return CMP_RD_APPEND; }
    if (p->pos < p->len && p->s[p->pos] == '|') { p->pos++; return CMP_RD_CLOBBER; }
    if (p->pos < p->len && p->s[p->pos] == '&') { p->pos++; return CMP_RD_DUP_OUT; }
    return CMP_RD_OUT;
}

static uint8_t lex_redir_in(P *p) {
    p->pos++;
    if (p->pos < p->len && p->s[p->pos] == '<') {
        p->pos++;
        if (p->pos < p->len && p->s[p->pos] == '<') { p->pos++; return CMP_RD_HERE_STR; }
        if (p->pos < p->len && p->s[p->pos] == '-') p->pos++;
        return CMP_RD_HEREDOC;
    }
    if (p->pos < p->len && p->s[p->pos] == '>') { p->pos++; return CMP_RD_RW; }
    if (p->pos < p->len && p->s[p->pos] == '&') { p->pos++; return CMP_RD_DUP_IN; }
    return CMP_RD_IN;
}

static bool lex_redir(P *p, Tok *t) {
    if (p->wl > 0 && p->wf == 0 && w_digits(p->wb, p->wl)) p->wl = 0; /* 丢弃 fd 数字 */
    uint8_t op = (p->s[p->pos] == '>') ? lex_redir_out(p) : lex_redir_in(p);
    word_then(p, t, TK_REDIR, op);
    return true;
}

static bool lex_lparen(P *p, Tok *t) {
    if (p->sp >= CMP_MAX_FRAMES) { fail_overflow(p, t); return true; }
    p->fr[p->sp].ret = p->mode;
    p->fr[p->sp].kind = FR_PAREN;
    p->sp++;
    p->pos++;
    word_then(p, t, TK_LPAREN, 0);
    return true;
}

static bool lex_rparen(P *p, Tok *t) {
    p->pos++;
    if (p->sp > 0 && p->fr[p->sp - 1].kind != FR_BT) {
        uint8_t kind = (p->fr[p->sp - 1].kind == FR_PAREN) ? TK_RPAREN : TK_SUB_CLOSE;
        p->sp--;
        p->mode = p->fr[p->sp].ret;
        word_then(p, t, kind, 0);
        return true;
    }
    /* 未匹配的 ')'：case 模式标签分隔 a) ... —— 作为分隔符冲刷当前词 */
    word_then(p, t, TK_SEP, 0);
    return true;
}

static bool lex_backtick(P *p, Tok *t) {
    if (p->sp > 0 && p->fr[p->sp - 1].kind == FR_BT) {
        p->sp--;
        p->mode = p->fr[p->sp].ret;
        p->pos++;
        word_then(p, t, TK_SUB_CLOSE, 0);
        return true;
    }
    /* PowerShell 单反引号转义启发：词中、后随字母且当前 token 内无配对反引号 */
    if (p->wl > 0 && p->pos + 1 < p->len && isalpha((unsigned char)p->s[p->pos + 1]) &&
        !has_later_bt(p)) {
        note_escape(p);
        wpush(p, p->s[p->pos + 1]);
        p->pos += 2;
        return false;
    }
    /* 词内空命令替换拼接：wh``oami 等价于 whoami，记引号拼接混淆证据 */
    if (p->wl > 0 && p->pos + 2 < p->len && p->s[p->pos + 1] == '`' &&
        is_attach(p->s[p->pos + 2])) {
        note_qsplit(p);
        p->pos += 2;
        return false;
    }
    return lex_bt_open(p, t, p->mode);
}

static bool lex_squote(P *p, Tok *t) {
    (void)t;
    if (p->wl > 0) note_qsplit(p);
    p->wf |= CMP_WF_SQUOTE;
    p->pos++;
    while (p->pos < p->len && p->s[p->pos] != '\'') { wpush(p, p->s[p->pos]); p->pos++; }
    if (p->pos < p->len) p->pos++;
    if (p->pos < p->len && is_attach(p->s[p->pos])) note_qsplit(p);
    return false;
}

static bool lex_dquote_open(P *p, Tok *t) {
    (void)t;
    if (p->wl > 0) note_qsplit(p);
    p->wf |= CMP_WF_DQUOTE;
    p->mode = 1;
    p->pos++;
    return false;
}

static bool lex_plain_escape(P *p, Tok *t) {
    (void)t;
    if (p->wl >= 2 && isalpha((unsigned char)p->wb[0]) && p->wb[1] == ':' &&
        !(p->wf & (CMP_WF_DQUOTE | CMP_WF_SQUOTE))) {
        wpush(p, '\\'); p->pos++; return false; /* 盘符路径：反斜杠是路径分隔符 */
    }
    if (p->pos + 1 < p->len && p->s[p->pos + 1] == '\n') {
        p->wf |= CMP_WF_LINE_CONT; p->pos += 2; return false;
    }
    if (p->pos + 2 < p->len && p->s[p->pos + 1] == '\r' && p->s[p->pos + 2] == '\n') {
        p->wf |= CMP_WF_LINE_CONT; p->pos += 3; return false;
    }
    if (p->pos + 1 < p->len) {
        note_escape(p); wpush(p, p->s[p->pos + 1]); p->pos += 2; return false;
    }
    p->pos++;
    return false;
}

static bool lex_caret(P *p, Tok *t) {
    (void)t;
    if (p->pos + 1 < p->len && p->s[p->pos + 1] != ' ' && p->s[p->pos + 1] != '\t' &&
        p->s[p->pos + 1] != '\n') {
        note_escape(p); wpush(p, p->s[p->pos + 1]); p->pos += 2; return false;
    }
    wpush(p, '^'); p->pos++;
    return false;
}

/* 词内空命令替换 $() 拼接：wh$()oami 等价于 whoami */
static bool lex_empty_sub_concat(P *p) {
    if (p->wl == 0 || p->pos + 3 >= p->len) return false;
    if (p->s[p->pos + 1] != '(' || p->s[p->pos + 2] != ')' || !is_attach(p->s[p->pos + 3]))
        return false;
    note_qsplit(p);
    p->pos += 3;
    return true;
}

static bool lex_plain_dollar(P *p, Tok *t) {
    if (p->pos + 1 < p->len && p->s[p->pos + 1] == '\'') {
        if (p->wl > 0) note_qsplit(p);
        p->wf |= CMP_WF_ANSI_C;
        p->pos += 2;
        parse_ansi_c(p);
        if (p->pos < p->len && is_attach(p->s[p->pos])) note_qsplit(p);
        return false;
    }
    if (p->pos + 1 < p->len && p->s[p->pos + 1] == '"') {
        if (p->wl > 0) note_qsplit(p);
        p->wf |= CMP_WF_DQUOTE;
        p->mode = 1; p->pos += 2;
        return false;
    }
    if (lex_empty_sub_concat(p)) return false;
    if (p->pos + 1 < p->len && p->s[p->pos + 1] == '(') {
        if (p->pos + 2 < p->len && p->s[p->pos + 2] == '(') p->wf |= CMP_WF_ARITH;
        return lex_paren_sub(p, t, p->mode);
    }
    return lex_dollar_var(p, t, false);
}

/* %VAR% / %VAR:~i,j% 子串；返回匹配结束位置 */
static size_t winvar_scan_end(const P *p, size_t k) {
    if (k >= p->len || p->s[k] != ':') return k;
    k++;
    size_t lim = k + 24;
    while (k < p->len && k < lim && p->s[k] != '%' && p->s[k] != ' ' &&
           p->s[k] != '\t' && p->s[k] != '\n') k++;
    return k;
}

static bool winvar_match(const P *p, size_t start, size_t *endp) {
    size_t j = start + 1;
    if (j >= p->len || !(isalpha((unsigned char)p->s[j]) || p->s[j] == '_')) return false;
    j++;
    while (j < p->len && (isalnum((unsigned char)p->s[j]) || p->s[j] == '_')) j++;
    size_t k = winvar_scan_end(p, j);
    if (k >= p->len || p->s[k] != '%') return false;
    *endp = k + 1;
    return true;
}

static bool lex_winvar(P *p, Tok *t) {
    (void)t;
    size_t end;
    if (winvar_match(p, p->pos, &end)) {
        p->wf |= CMP_WF_VAR | CMP_WF_WINVAR;
        p->pos = end;
        return false;
    }
    wpush(p, '%'); p->pos++;
    return false;
}

/* !VAR! 延迟展开；未闭合或非标识符时按普通字符 '!' 处理（必须推进 pos） */
static bool lex_delayed_var(P *p, Tok *t) {
    (void)t;
    if (p->pos + 2 < p->len &&
        (isalpha((unsigned char)p->s[p->pos + 1]) || p->s[p->pos + 1] == '_')) {
        size_t j = p->pos + 2;
        while (j < p->len && (isalnum((unsigned char)p->s[j]) || p->s[j] == '_')) j++;
        if (j < p->len && p->s[j] == '!') {
            p->wf |= CMP_WF_VAR | CMP_WF_WINVAR | CMP_WF_DELAYED;
            p->pos = j + 1;
            return false;
        }
    }
    wpush(p, '!');
    p->pos++;
    return false;
}

static bool lex_hash(P *p, Tok *t) {
    (void)t;
    if (p->wl == 0 && p->wf == 0) {
        while (p->pos < p->len && p->s[p->pos] != '\n') p->pos++;
        return false;
    }
    wpush(p, '#'); p->pos++;
    return false;
}

static bool lex_eq(P *p, Tok *t) {
    (void)t;
    if (!(p->wf & (CMP_WF_DQUOTE | CMP_WF_SQUOTE | CMP_WF_ESCAPE | CMP_WF_ANSI_C | CMP_WF_VAR)) &&
        w_is_ident(p->wb, p->wl))
        p->wf |= CMP_WF_ASSIGN;
    wpush(p, '='); p->pos++;
    return false;
}

static bool lex_glob(P *p, Tok *t) {
    (void)t;
    p->wf |= CMP_WF_GLOB;
    wpush(p, p->s[p->pos]);
    p->pos++;
    return false;
}

static bool lex_plain_char(P *p, Tok *t) {
    (void)t;
    wpush(p, p->s[p->pos]);
    p->pos++;
    return false;
}

typedef bool (*LexFn)(P *p, Tok *t);

/* 普通模式字符分派表：普通词字符走 PLAIN_TBL 快路径，其余按字符查表 */
static const LexFn LEX_TBL[256] = {
    [' '] = lex_space, ['\t'] = lex_space, ['\r'] = lex_space,
    ['\n'] = lex_newline, [';'] = lex_semicolon, ['&'] = lex_amp, ['|'] = lex_bar,
    ['<'] = lex_redir, ['>'] = lex_redir, ['('] = lex_lparen, [')'] = lex_rparen,
    ['`'] = lex_backtick, ['\''] = lex_squote, ['"'] = lex_dquote_open,
    ['\\'] = lex_plain_escape, ['^'] = lex_caret, ['$'] = lex_plain_dollar,
    ['%'] = lex_winvar, ['!'] = lex_delayed_var, ['#'] = lex_hash, ['='] = lex_eq,
    ['*'] = lex_glob, ['?'] = lex_glob, ['['] = lex_glob
};

static bool lex_plain(P *p, Tok *t) {
    unsigned char c = (unsigned char)p->s[p->pos];
    if (PLAIN_TBL[c]) { lex_plain_run(p); return false; }
    const LexFn fn = LEX_TBL[c];
    return fn ? fn(p, t) : lex_plain_char(p, t);
}

static void lex_next(P *p, Tok *t) {
    if (p->has_pend) { *t = p->pend; p->has_pend = false; return; }
    if (p->overflow) { set_tok(t, TK_OVERFLOW, 0, NULL, 0, 0); return; }
    if (p->hd_active) { p->pos = p->hd_resume; p->hd_active = false; }

    for (;;) {
        if (p->pos >= p->len) {
            if (emit_word(p, t)) return;
            set_tok(t, TK_EOF, 0, NULL, 0, 0);
            return;
        }
        bool got = (p->mode == 1) ? lex_dquote(p, t) : lex_plain(p, t);
        if (got) return;
    }
}

/* ==================== 递归下降语法分析 ==================== */
static const char *kw_of(const Tok *t) {
    if (t->kind != TK_WORD) return NULL;
    if (t->flags & (CMP_WF_DQUOTE | CMP_WF_SQUOTE | CMP_WF_ANSI_C | CMP_WF_ESCAPE |
                    CMP_WF_VAR | CMP_WF_WINVAR | CMP_WF_ASSIGN | CMP_WF_QSPLIT))
        return NULL;
    static const struct { const char *s; uint8_t n; } KWS[] = {
        {"if", 2}, {"then", 4}, {"elif", 4}, {"else", 4}, {"fi", 2}, {"for", 3}, {"in", 2},
        {"do", 2}, {"done", 4}, {"while", 5}, {"until", 5}, {"case", 4}, {"esac", 4},
        {"select", 6}, {"function", 8}, {"time", 4}, {"coproc", 6}, {"!", 1}, {"{", 1},
        {"}", 1}, {"[[", 2}, {"]]", 2}
    };
    for (size_t i = 0; i < sizeof KWS / sizeof KWS[0]; i++) {
        if (t->len == KWS[i].n && memcmp(t->w, KWS[i].s, KWS[i].n) == 0) return KWS[i].s;
    }
    return NULL;
}

static bool is_kw(const Tok *t, const char *kw) {
    size_t l = strlen(kw);
    return t->kind == TK_WORD && t->len == l && memcmp(t->w, kw, l) == 0 && kw_of(t) != NULL;
}

static void next_tok(P *p, Tok *t) {
    if (p->nunget > 0) { *t = p->unget[--p->nunget]; return; }
    lex_next(p, t);
}

static void unget_tok(P *p, const Tok *t) {
    if (p->nunget < 2) p->unget[p->nunget++] = *t; /* LIFO：先 unget 的靠后被弹出 */
}

static void parse_list(P *p, int stop);

/* 简单命令解析状态（parse_simple 的局部状态，跨辅助函数传递） */
typedef struct {
    P   *p;
    int  ncmd;
    bool saw_cmd;
    bool seen_for;   /* 刚消费关键字 for，等下一个词判断是否 cmd 方言 for /f */
    bool for_cmd;    /* cmd 方言 for /f|/d|/l：in ('cmd') 括号内是子命令 */
    bool after_in;
} SimpleSt;

static bool simple_is_stop(uint8_t kind) {
    return kind == TK_EOF || kind == TK_OVERFLOW || kind == TK_SEP || kind == TK_PIPE ||
           kind == TK_RPAREN || kind == TK_SUB_CLOSE;
}

static void simple_subparse(P *p, int stop) {
    p->ops->on_sub_open(p->ctx, 1);
    parse_list(p, stop);
    p->ops->on_sub_close(p->ctx, 1);
}

static void simple_redirect(P *p, const Tok *t) {
    Tok tgt;
    next_tok(p, &tgt);
    if (tgt.kind != TK_WORD) { unget_tok(p, &tgt); return; }
    p->ops->on_redirect(p->ctx, tgt.w, tgt.len, tgt.flags, t->op);
    if (t->op == CMP_RD_HEREDOC) arm_heredoc(p, &tgt);
}

static void simple_lparen(SimpleSt *s) {
    P *p = s->p;
    /* cmd 方言 for /f ... in ('cmd')：括号内单引号命令是子命令，按子壳递归解析 */
    if (s->for_cmd && s->after_in) {
        simple_subparse(p, 1);
        s->after_in = false;
        return;
    }
    s->seen_for = false;
    /* 简单命令内部的 '(' 不是子壳（子壳只在 list 层命令位/分隔符后由 parse_list 处理）。
     * 这里只识别函数定义 name()；其余情况忽略 '('，后续 token 仍按当前命令参数解析，
     * 避免把 JS/Java 的 foo('id')、SQL VALUES ('x') 误判成子壳里的命令。 */
    if (s->saw_cmd && s->ncmd == 1) {
        Tok nx;
        next_tok(p, &nx);
        if (nx.kind == TK_RPAREN) {
            p->ops->on_keyword(p->ctx, "()", 2);
            s->saw_cmd = false;
            s->ncmd = 0;
            return;
        }
        unget_tok(p, &nx);
    }
}

static bool simple_is_in_word(const Tok *t) {
    return t->len == 2 &&
           (t->w[0] == 'i' || t->w[0] == 'I') && (t->w[1] == 'n' || t->w[1] == 'N') &&
           (t->flags & (CMP_WF_SQUOTE | CMP_WF_DQUOTE | CMP_WF_ANSI_C | CMP_WF_VAR)) == 0;
}

static bool simple_keyword(SimpleSt *s, const Tok *t) {
    P *p = s->p;
    const char *kw = kw_of(t);
    if (!kw) return false;
    p->ops->on_keyword(p->ctx, kw, t->len);
    if (strcmp(kw, "for") == 0) s->seen_for = true;
    if (strcmp(kw, "function") == 0) {
        Tok nm;
        next_tok(p, &nm);
        if (nm.kind != TK_WORD) unget_tok(p, &nm);
    }
    return true;
}

/* 函数定义 name()：lookahead 两个 token */
static bool simple_funcdef(P *p) {
    Tok nx, nx2;
    next_tok(p, &nx);
    if (nx.kind != TK_LPAREN) { unget_tok(p, &nx); return false; }
    next_tok(p, &nx2);
    if (nx2.kind == TK_RPAREN) {
        p->ops->on_keyword(p->ctx, "()", 2);
        return true;
    }
    unget_tok(p, &nx2);
    unget_tok(p, &nx);
    return false;
}

static void simple_word(SimpleSt *s, const Tok *t) {
    P *p = s->p;
    if (!s->saw_cmd) {
        if (simple_keyword(s, t)) return;
        if (s->seen_for) {
            if (t->len > 0 && t->w[0] == '/') s->for_cmd = true;
            s->seen_for = false;
        }
        if (t->flags & CMP_WF_ASSIGN) {
            p->ops->on_assign(p->ctx, t->w, t->len, t->flags);
            return;
        }
        if (simple_funcdef(p)) return;
        p->ops->on_word(p->ctx, t->w, t->len, t->flags, CMP_POS_CMD, t->raw, t->rawlen);
        s->saw_cmd = true;
        s->ncmd = 1;
        s->after_in = false;
        return;
    }
    p->ops->on_word(p->ctx, t->w, t->len, t->flags, CMP_POS_ARG, t->raw, t->rawlen);
    s->after_in = s->for_cmd && simple_is_in_word(t);
    s->ncmd++;
}

static void parse_simple(P *p) {
    Tok t;
    SimpleSt s = { p, 0, false, false, false, false };

    for (;;) {
        if (p->overflow) return;
        next_tok(p, &t);
        if (simple_is_stop(t.kind)) { unget_tok(p, &t); return; }
        if (t.kind == TK_SUB_OPEN) { simple_subparse(p, 2); continue; }
        if (t.kind == TK_REDIR) { simple_redirect(p, &t); continue; }
        if (t.kind == TK_LPAREN) { simple_lparen(&s); continue; }
        if (t.kind != TK_WORD) { unget_tok(p, &t); return; }
        if (t.flags & CMP_WF_IFS) { /* 零长 IFS 词：分隔但不算命令/参数 */
            p->ops->on_word(p->ctx, t.w, 0, t.flags, CMP_POS_ARG, NULL, 0);
            continue;
        }
        if (is_kw(&t, "{") || is_kw(&t, "}")) {
            p->ops->on_list_sep(p->ctx, 2);
            s.saw_cmd = false;
            s.ncmd = 0;
            continue;
        }
        simple_word(&s, &t);
    }
}

/* list 层 token 分派；返回 true 表示子脚本结束（应返回上一层） */
static bool parse_list_tok(P *p, const Tok *t, int stop) {
    switch (t->kind) {
        case TK_SEP:
            p->ops->on_list_sep(p->ctx, t->op);
            return false;
        case TK_PIPE:
            p->ops->on_pipe(p->ctx);
            return false;
        case TK_LPAREN:
        case TK_SUB_OPEN: {
            bool sub = (t->kind == TK_SUB_OPEN);
            p->ops->on_sub_open(p->ctx, sub);
            parse_list(p, sub ? 2 : 1);
            p->ops->on_sub_close(p->ctx, sub);
            return false;
        }
        case TK_RPAREN:
            return stop == 1;
        case TK_SUB_CLOSE:
            return stop == 2;
        case TK_WORD:
        case TK_REDIR:
            unget_tok(p, t);
            parse_simple(p);
            return false;
        default:
            return t->kind == TK_EOF || t->kind == TK_OVERFLOW;
    }
}

static void parse_list(P *p, int stop) {
    if (p->overflow) return;
    if (++p->depth > CMP_MAX_DEPTH) {
        p->depth--;
        p->overflow = true;
        p->ops->on_overflow(p->ctx, 1);
        return;
    }
    Tok t;
    while (!p->overflow) {
        next_tok(p, &t);
        if (parse_list_tok(p, &t, stop)) break;
    }
    p->depth--;
}

bool cmdi_parse(const char *src, size_t len, const CmdiParserOps *ops, void *ctx, int depth) {
    if (!src || !ops) return false;
    P p;
    p.ops = ops;
    p.ctx = ctx;
    p.s = src;
    p.len = len;
    p.pos = 0;
    p.mode = 0;
    p.sp = 0;
    p.depth = depth;
    p.overflow = false;
    p.wl = 0;
    p.rawl = 0;
    p.wf = 0;
    p.qs_n = 0;
    p.esc_n = 0;
    p.wslot = 0;
    p.rwslot = 0;
    p.nunget = 0;
    p.has_pend = false;
    p.hd_len = 0;
    p.hd_active = false;
    p.hd_resume = 0;
    parse_list(&p, 0);
    return !p.overflow;
}
