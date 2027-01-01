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

/* 读取 ${...} 或 $name / $1 / $@ 等变量；返回 1 表示已消费，*is_ifs 表示 IFS */
static int scan_dollar_var(P *p, bool *is_ifs) {
    size_t i = p->pos;
    *is_ifs = false;
    if (i + 1 >= p->len) return 0;
    char e = p->s[i + 1];
    if (e == '{') {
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
    if (isalpha((unsigned char)e) || e == '_') {
        size_t j = i + 2;
        while (j < p->len && (isalnum((unsigned char)p->s[j]) || p->s[j] == '_')) j++;
        if (j == i + 4 && memcmp(p->s + i + 1, "IFS", 3) == 0) *is_ifs = true;
        p->pos = j;
        return 1;
    }
    if (isdigit((unsigned char)e)) { p->pos = i + 2; return 1; }
    if (e == '@' || e == '*' || e == '#' || e == '?' || e == '$' || e == '!' || e == '-') {
        p->pos = i + 2;
        return 1;
    }
    return 0;
}

/* ANSI-C 引号内容：$'...' 内解码（hex / 八进制 / 常见控制转义） */
static void parse_ansi_c(P *p) {
    while (p->pos < p->len) {
        char c = p->s[p->pos];
        if (c == '\'') { p->pos++; return; }
        if (c == '\\' && p->pos + 1 < p->len) {
            char e = p->s[p->pos + 1];
            if (e == 'x' || e == 'X') {
                size_t j = p->pos + 2;
                int val = 0, nd = 0;
                while (j < p->len && nd < 2 && isxdigit((unsigned char)p->s[j])) {
                    val = val * 16 + cmdi_hexval(p->s[j]); j++; nd++;
                }
                if (nd > 0) { wpush(p, (char)val); p->pos = j; continue; }
            }
            if (e >= '0' && e <= '7') {
                size_t j = p->pos + 1;
                int val = 0, nd = 0;
                while (j < p->len && nd < 3 && p->s[j] >= '0' && p->s[j] <= '7') {
                    val = val * 8 + (p->s[j] - '0'); j++; nd++;
                }
                wpush(p, (char)(val & 0xFF));
                p->pos = j;
                continue;
            }
            switch (e) {
                case 'n': wpush(p, '\n'); break;
                case 'r': wpush(p, '\r'); break;
                case 't': wpush(p, '\t'); break;
                case 'a': wpush(p, '\a'); break;
                case 'b': wpush(p, '\b'); break;
                case 'f': wpush(p, '\f'); break;
                case 'v': wpush(p, '\v'); break;
                case 'e': case 'E': wpush(p, 0x1B); break;
                case '\\': wpush(p, '\\'); break;
                case '\'': wpush(p, '\''); break;
                case '"':  wpush(p, '"'); break;
                case '?':  wpush(p, '?'); break;
                default:   wpush(p, e); break;
            }
            p->pos += 2;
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

static void arm_heredoc(P *p, const Tok *delim) {
    if (delim->len == 0 || delim->len >= sizeof p->hd) return;
    size_t body_start;
    if (p->pos > 0 && p->s[p->pos - 1] == '\n') {
        body_start = p->pos; /* 行尾换行已被词法消费（目标词是行尾词） */
    } else {
        if (!heredoc_rest_empty(p)) return; /* 行内后续还有命令：不在本子集处理 */
        size_t i = p->pos;
        while (i < p->len && p->s[i] != '\n') i++;
        body_start = (i < p->len) ? i + 1 : p->len;
    }
    memcpy(p->hd, delim->w, delim->len);
    p->hd_len = delim->len;

    size_t q = body_start;
    size_t body_end = body_start;
    while (q < p->len) {
        size_t ls = q;
        while (q < p->len && p->s[q] != '\n') q++;
        size_t le = q;
        if (le > ls && p->s[le - 1] == '\r') le--;
        if (le - ls == p->hd_len && memcmp(p->s + ls, p->hd, p->hd_len) == 0) {
            body_end = ls;
            if (q < p->len) q++;
            break;
        }
        if (q < p->len) q++;
        body_end = q;
    }
    if (p->ops->on_heredoc && body_end > body_start)
        p->ops->on_heredoc(p->ctx, p->s + body_start, body_end - body_start);
    p->hd_resume = q;
    p->hd_active = true;
}

/* ==================== 词法：取下一个 token ==================== */
static void fail_overflow(P *p, Tok *t) {
    p->overflow = true;
    set_tok(t, TK_OVERFLOW, 0, NULL, 0, 0);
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
        char c = p->s[p->pos];

        /* ---------- 双引号内部 ---------- */
        if (p->mode == 1) {
            if (c == '"') {
                p->mode = 0; p->pos++;
                if (p->pos < p->len && is_attach(p->s[p->pos])) note_qsplit(p);
                continue;
            }
            if (c == '\\') {
                if (p->pos + 1 < p->len) {
                    char e = p->s[p->pos + 1];
                    if (e == '\n') { p->wf |= CMP_WF_LINE_CONT; p->pos += 2; continue; }
                    if (e == '\r' && p->pos + 2 < p->len && p->s[p->pos + 2] == '\n') {
                        p->wf |= CMP_WF_LINE_CONT; p->pos += 3; continue;
                    }
                    if (e == '"' || e == '$' || e == '`' || e == '\\') {
                        note_escape(p); wpush(p, e); p->pos += 2; continue;
                    }
                }
                wpush(p, '\\'); p->pos++;
                continue;
            }
            if (c == '`') {
                if (p->sp >= CMP_MAX_FRAMES) { fail_overflow(p, t); return; }
                p->fr[p->sp].ret = 1; p->fr[p->sp].kind = FR_BT; p->sp++;
                p->mode = 0; p->pos++;
                if (emit_word(p, t)) { set_pend(p, TK_SUB_OPEN, 0); return; }
                set_tok(t, TK_SUB_OPEN, 0, NULL, 0, 0);
                return;
            }
            if (c == '$' && p->pos + 1 < p->len && p->s[p->pos + 1] == '(') {
                if (p->sp >= CMP_MAX_FRAMES) { fail_overflow(p, t); return; }
                p->fr[p->sp].ret = 1; p->fr[p->sp].kind = FR_SUB; p->sp++;
                p->mode = 0; p->pos += 2;
                if (emit_word(p, t)) { set_pend(p, TK_SUB_OPEN, 0); return; }
                set_tok(t, TK_SUB_OPEN, 0, NULL, 0, 0);
                return;
            }
            if (c == '$') {
                bool is_ifs = false;
                size_t vs = p->pos;
                if (scan_dollar_var(p, &is_ifs)) {
                    for (size_t k = vs; k < p->pos && p->rawl < CMDI_WBUF - 4; k++)
                        p->rawb[p->rawl++] = p->s[k];
                    p->wf |= CMP_WF_VAR;
                    continue;
                }
                wpush(p, '$'); p->pos++;
                continue;
            }
            wpush(p, c); p->pos++;
            continue;
        }

        /* ---------- 普通模式 ---------- */
        /* 快路径：普通词字符连续段（字母数字与常见路径/参数符号），成段搬入词缓冲 */
        if (PLAIN_TBL[(unsigned char)c]) {
            uint16_t wl = p->wl;
            size_t pos = p->pos, n = p->len;
            const char *sp = p->s;
            do {
                if (wl < CMDI_WBUF - 1) p->wb[wl++] = sp[pos];
                pos++;
            } while (pos < n && PLAIN_TBL[(unsigned char)sp[pos]]);
            p->wl = wl;
            p->pos = pos;
            continue;
        }
        if (c == ' ' || c == '\t' || c == '\r') {
            p->pos++;
            if (emit_word(p, t)) return;
            continue;
        }
        if (c == '\n') {
            p->pos++;
            word_then(p, t, TK_SEP, 0); return;
        }
        if (c == ';') {
            p->pos++;
            if (p->pos < p->len && p->s[p->pos] == ';') {
                p->pos++;
                if (p->pos < p->len && p->s[p->pos] == '&') p->pos++;
            } else if (p->pos < p->len && p->s[p->pos] == '&') {
                p->pos++;
            }
            word_then(p, t, TK_SEP, 0); return;
        }
        if (c == '&') {
            if (p->pos + 1 < p->len && p->s[p->pos + 1] == '&') {
                p->pos += 2;
                word_then(p, t, TK_SEP, 1); return;
            }
            if (p->pos + 1 < p->len && p->s[p->pos + 1] == '>') {
                uint8_t op = CMP_RD_AND_OUT;
                p->pos += 2;
                if (p->pos < p->len && p->s[p->pos] == '>') { op = CMP_RD_AND_APPEND; p->pos++; }
                word_then(p, t, TK_REDIR, op); return;
            }
            p->pos++;
            word_then(p, t, TK_SEP, 0); return;
        }
        if (c == '|') {
            if (p->pos + 1 < p->len && p->s[p->pos + 1] == '|') {
                p->pos += 2;
                word_then(p, t, TK_SEP, 1); return;
            }
            p->pos++;
            if (p->pos < p->len && p->s[p->pos] == '&') p->pos++;
            word_then(p, t, TK_PIPE, 0); return;
        }
        if (c == '<' || c == '>') {
            if (p->wl > 0 && p->wf == 0 && w_digits(p->wb, p->wl)) p->wl = 0; /* 丢弃 fd 数字 */
            uint8_t op;
            if (c == '>') {
                p->pos++;
                if (p->pos < p->len && p->s[p->pos] == '>') { op = CMP_RD_APPEND; p->pos++; }
                else if (p->pos < p->len && p->s[p->pos] == '|') { op = CMP_RD_CLOBBER; p->pos++; }
                else if (p->pos < p->len && p->s[p->pos] == '&') { op = CMP_RD_DUP_OUT; p->pos++; }
                else op = CMP_RD_OUT;
            } else {
                p->pos++;
                if (p->pos < p->len && p->s[p->pos] == '<') {
                    p->pos++;
                    if (p->pos < p->len && p->s[p->pos] == '<') { op = CMP_RD_HERE_STR; p->pos++; }
                    else {
                        op = CMP_RD_HEREDOC;
                        if (p->pos < p->len && p->s[p->pos] == '-') p->pos++;
                    }
                } else if (p->pos < p->len && p->s[p->pos] == '>') { op = CMP_RD_RW; p->pos++; }
                else if (p->pos < p->len && p->s[p->pos] == '&') { op = CMP_RD_DUP_IN; p->pos++; }
                else op = CMP_RD_IN;
            }
            word_then(p, t, TK_REDIR, op); return;
        }
        if (c == '(') {
            if (p->sp >= CMP_MAX_FRAMES) { fail_overflow(p, t); return; }
            p->fr[p->sp].ret = p->mode; p->fr[p->sp].kind = FR_PAREN; p->sp++;
            p->pos++;
            word_then(p, t, TK_LPAREN, 0); return;
        }
        if (c == ')') {
            p->pos++;
            if (p->sp > 0 && p->fr[p->sp - 1].kind == FR_PAREN) {
                p->sp--; p->mode = p->fr[p->sp].ret;
                word_then(p, t, TK_RPAREN, 0); return;
            }
            if (p->sp > 0 && p->fr[p->sp - 1].kind == FR_SUB) {
                p->sp--; p->mode = p->fr[p->sp].ret;
                word_then(p, t, TK_SUB_CLOSE, 0); return;
            }
            /* 未匹配的 ')'：case 模式标签分隔 a) ... 或反引号内 ')' —— 作为分隔符冲刷当前词 */
            word_then(p, t, TK_SEP, 0); return;
        }
        if (c == '`') {
            if (p->sp > 0 && p->fr[p->sp - 1].kind == FR_BT) {
                p->sp--; p->mode = p->fr[p->sp].ret; p->pos++;
                word_then(p, t, TK_SUB_CLOSE, 0); return;
            }
            /* PowerShell 单反引号转义启发：词中、后随字母且当前 token 内无配对反引号 */
            if (p->wl > 0 && p->pos + 1 < p->len && isalpha((unsigned char)p->s[p->pos + 1]) &&
                !has_later_bt(p)) {
                note_escape(p); wpush(p, p->s[p->pos + 1]); p->pos += 2; continue;
            }
            /* 词内空命令替换拼接：sh 中 wh``oami 的空替换输出为空，等价于 whoami；
             * 与引号拼接同类（去掉两个反引号继续累积当前词），记引号拼接混淆证据。 */
            if (p->wl > 0 && p->pos + 2 < p->len && p->s[p->pos + 1] == '`' &&
                is_attach(p->s[p->pos + 2])) {
                note_qsplit(p);
                p->pos += 2;
                continue;
            }
            if (p->sp >= CMP_MAX_FRAMES) { fail_overflow(p, t); return; }
            p->fr[p->sp].ret = p->mode; p->fr[p->sp].kind = FR_BT; p->sp++;
            p->pos++;
            if (emit_word(p, t)) { set_pend(p, TK_SUB_OPEN, 0); return; }
            set_tok(t, TK_SUB_OPEN, 0, NULL, 0, 0);
            return;
        }
        if (c == '\'') {
            if (p->wl > 0) note_qsplit(p);
            p->wf |= CMP_WF_SQUOTE;
            p->pos++;
            while (p->pos < p->len && p->s[p->pos] != '\'') { wpush(p, p->s[p->pos]); p->pos++; }
            if (p->pos < p->len) p->pos++;
            if (p->pos < p->len && is_attach(p->s[p->pos])) note_qsplit(p);
            continue;
        }
        if (c == '"') {
            if (p->wl > 0) note_qsplit(p);
            p->wf |= CMP_WF_DQUOTE;
            p->mode = 1; p->pos++;
            continue;
        }
        if (c == '\\') {
            if (p->wl >= 2 && isalpha((unsigned char)p->wb[0]) && p->wb[1] == ':' &&
                !(p->wf & (CMP_WF_DQUOTE | CMP_WF_SQUOTE))) {
                wpush(p, '\\'); p->pos++; continue; /* 盘符路径：反斜杠是路径分隔符 */
            }
            if (p->pos + 1 < p->len && p->s[p->pos + 1] == '\n') {
                p->wf |= CMP_WF_LINE_CONT; p->pos += 2; continue;
            }
            if (p->pos + 2 < p->len && p->s[p->pos + 1] == '\r' && p->s[p->pos + 2] == '\n') {
                p->wf |= CMP_WF_LINE_CONT; p->pos += 3; continue;
            }
            if (p->pos + 1 < p->len) {
                note_escape(p); wpush(p, p->s[p->pos + 1]); p->pos += 2; continue;
            }
            p->pos++;
            continue;
        }
        if (c == '^') {
            if (p->pos + 1 < p->len && p->s[p->pos + 1] != ' ' && p->s[p->pos + 1] != '\t' &&
                p->s[p->pos + 1] != '\n') {
                note_escape(p); wpush(p, p->s[p->pos + 1]); p->pos += 2; continue;
            }
            wpush(p, '^'); p->pos++;
            continue;
        }
        if (c == '$') {
            if (p->pos + 1 < p->len && p->s[p->pos + 1] == '\'') {
                if (p->wl > 0) note_qsplit(p);
                p->wf |= CMP_WF_ANSI_C;
                p->pos += 2;
                parse_ansi_c(p);
                if (p->pos < p->len && is_attach(p->s[p->pos])) note_qsplit(p);
                continue;
            }
            if (p->pos + 1 < p->len && p->s[p->pos + 1] == '"') {
                if (p->wl > 0) note_qsplit(p);
                p->wf |= CMP_WF_DQUOTE;
                p->mode = 1; p->pos += 2;
                continue;
            }
            /* 词内空 $() 拼接：wh$()oami 同样等价于 whoami */
            if (p->wl > 0 && p->pos + 3 < p->len && p->s[p->pos + 1] == '(' &&
                p->s[p->pos + 2] == ')' && is_attach(p->s[p->pos + 3])) {
                note_qsplit(p);
                p->pos += 3;
                continue;
            }
            if (p->pos + 1 < p->len && p->s[p->pos + 1] == '(') {
                if (p->sp >= CMP_MAX_FRAMES) { fail_overflow(p, t); return; }
                if (p->pos + 2 < p->len && p->s[p->pos + 2] == '(') p->wf |= CMP_WF_ARITH;
                p->fr[p->sp].ret = p->mode; p->fr[p->sp].kind = FR_SUB; p->sp++;
                p->mode = 0;
                p->pos += 2;
                if (emit_word(p, t)) { set_pend(p, TK_SUB_OPEN, 0); return; }
                set_tok(t, TK_SUB_OPEN, 0, NULL, 0, 0);
                return;
            }
            bool is_ifs = false;
            size_t vs = p->pos;
            if (scan_dollar_var(p, &is_ifs)) {
                for (size_t k = vs; k < p->pos && p->rawl < CMDI_WBUF - 4; k++)
                    p->rawb[p->rawl++] = p->s[k];
                if (is_ifs) {
                    Tok ifs;
                    set_tok(&ifs, TK_WORD, 0, NULL, 0, CMP_WF_IFS);
                    if (emit_word(p, t)) { p->pend = ifs; p->has_pend = true; return; }
                    *t = ifs;
                    return;
                }
                p->wf |= CMP_WF_VAR;
                continue;
            }
            wpush(p, '$'); p->pos++;
            continue;
        }
        if (c == '%') {
            size_t j = p->pos + 1;
            if (j < p->len && (isalpha((unsigned char)p->s[j]) || p->s[j] == '_')) {
                j++;
                while (j < p->len && (isalnum((unsigned char)p->s[j]) || p->s[j] == '_')) j++;
                size_t k = j;
                if (k < p->len && p->s[k] == ':') { /* %VAR:~i,j% 子串形式 */
                    k++;
                    size_t lim = k + 24;
                    while (k < p->len && k < lim && p->s[k] != '%' && p->s[k] != ' ' &&
                           p->s[k] != '\t' && p->s[k] != '\n') k++;
                }
                if (k < p->len && p->s[k] == '%') {
                    p->wf |= CMP_WF_VAR | CMP_WF_WINVAR;
                    p->pos = k + 1;
                    continue;
                }
            }
            wpush(p, '%'); p->pos++;
            continue;
        }
        if (c == '!' && p->pos + 2 < p->len &&
            (isalpha((unsigned char)p->s[p->pos + 1]) || p->s[p->pos + 1] == '_')) {
            size_t j = p->pos + 2;
            while (j < p->len && (isalnum((unsigned char)p->s[j]) || p->s[j] == '_')) j++;
            if (j < p->len && p->s[j] == '!') {
                p->wf |= CMP_WF_VAR | CMP_WF_WINVAR | CMP_WF_DELAYED;
                p->pos = j + 1;
                continue;
            }
        }
        if (c == '#' && p->wl == 0 && p->wf == 0) {
            while (p->pos < p->len && p->s[p->pos] != '\n') p->pos++;
            continue;
        }
        if (c == '=' ) {
            if (!(p->wf & (CMP_WF_DQUOTE | CMP_WF_SQUOTE | CMP_WF_ESCAPE | CMP_WF_ANSI_C | CMP_WF_VAR)) &&
                w_is_ident(p->wb, p->wl))
                p->wf |= CMP_WF_ASSIGN;
            wpush(p, '='); p->pos++;
            continue;
        }
        if (c == '*' || c == '?' || c == '[') p->wf |= CMP_WF_GLOB;
        wpush(p, c);
        p->pos++;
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

static void parse_simple(P *p) {
    Tok t;
    int ncmd = 0;
    bool saw_cmd = false;
    bool seen_for = false;   /* 刚消费关键字 for，等下一个词判断是否 cmd 方言 for /f */
    bool for_cmd = false;    /* cmd 方言 for /f|/d|/l：in ('cmd') 括号内是子命令 */
    bool after_in = false;

    for (;;) {
        if (p->overflow) return;
        next_tok(p, &t);
        if (t.kind == TK_EOF || t.kind == TK_OVERFLOW || t.kind == TK_SEP || t.kind == TK_PIPE ||
            t.kind == TK_RPAREN || t.kind == TK_SUB_CLOSE) {
            unget_tok(p, &t);
            return;
        }
        if (t.kind == TK_SUB_OPEN) { /* 兜底：子命令替换入口 */
            p->ops->on_sub_open(p->ctx, 1);
            parse_list(p, 2);
            p->ops->on_sub_close(p->ctx, 1);
            continue;
        }
        if (t.kind == TK_REDIR) {
            uint8_t op = t.op;
            Tok tgt;
            next_tok(p, &tgt);
            if (tgt.kind == TK_WORD) {
                p->ops->on_redirect(p->ctx, tgt.w, tgt.len, tgt.flags, op);
                if (op == CMP_RD_HEREDOC) arm_heredoc(p, &tgt);
            } else {
                unget_tok(p, &tgt);
            }
            continue;
        }
        if (t.kind == TK_LPAREN) {
            /* cmd 方言 for /f ... in ('cmd')：括号内单引号命令是子命令，按子壳递归解析 */
            if (for_cmd && after_in) {
                p->ops->on_sub_open(p->ctx, 1);
                parse_list(p, 1);
                p->ops->on_sub_close(p->ctx, 1);
                after_in = false;
                continue;
            }
            seen_for = false;
            /* 简单命令内部的 '(' 不是子壳（子壳只在 list 层命令位/分隔符后由 parse_list 处理）。
             * 这里只识别函数定义 name()；其余情况忽略 '('，后续 token 仍按当前命令参数解析，
             * 避免把 JS/Java 的 foo('id')、SQL VALUES ('x') 误判成子壳里的命令。 */
            if (saw_cmd && ncmd == 1) {
                Tok nx;
                next_tok(p, &nx);
                if (nx.kind == TK_RPAREN) {
                    p->ops->on_keyword(p->ctx, "()", 2);
                    saw_cmd = false; ncmd = 0;
                    continue;
                }
                unget_tok(p, &nx);
            }
            continue;
        }
        if (t.kind != TK_WORD) {
            unget_tok(p, &t);
            return;
        }

        /* ---- 词 token ---- */
        bool is_in_word = (t.kind == TK_WORD && t.len == 2 &&
                           (t.w[0] == 'i' || t.w[0] == 'I') && (t.w[1] == 'n' || t.w[1] == 'N') &&
                           (t.flags & (CMP_WF_SQUOTE | CMP_WF_DQUOTE | CMP_WF_ANSI_C | CMP_WF_VAR)) == 0);
        if (t.flags & CMP_WF_IFS) { /* 零长 IFS 词：分隔但不算命令/参数 */
            p->ops->on_word(p->ctx, t.w, 0, t.flags, CMP_POS_ARG, NULL, 0);
            continue;
        }
        if (is_kw(&t, "{") || is_kw(&t, "}")) {
            p->ops->on_list_sep(p->ctx, 2);
            saw_cmd = false; ncmd = 0;
            continue;
        }
        if (!saw_cmd) {
            const char *kw = kw_of(&t);
            if (kw) {
                p->ops->on_keyword(p->ctx, kw, t.len);
                if (strcmp(kw, "for") == 0) seen_for = true;
                if (strcmp(kw, "function") == 0) {
                    Tok nm;
                    next_tok(p, &nm);
                    if (nm.kind != TK_WORD) unget_tok(p, &nm);
                }
                continue;
            }
            if (seen_for) {
                if (t.len > 0 && t.w[0] == '/') for_cmd = true;
                seen_for = false;
            }
            if (t.flags & CMP_WF_ASSIGN) {
                p->ops->on_assign(p->ctx, t.w, t.len, t.flags);
                continue;
            }
            /* 函数定义 name()：lookahead 两个 token */
            Tok nx;
            next_tok(p, &nx);
            if (nx.kind == TK_LPAREN) {
                Tok nx2;
                next_tok(p, &nx2);
                if (nx2.kind == TK_RPAREN) {
                    p->ops->on_keyword(p->ctx, "()", 2);
                    continue;
                }
                unget_tok(p, &nx2);
                unget_tok(p, &nx);
            } else {
                unget_tok(p, &nx);
            }
            p->ops->on_word(p->ctx, t.w, t.len, t.flags, CMP_POS_CMD, t.raw, t.rawlen);
            saw_cmd = true; ncmd = 1;
            after_in = false;
            continue;
        }
        p->ops->on_word(p->ctx, t.w, t.len, t.flags, CMP_POS_ARG, t.raw, t.rawlen);
        after_in = for_cmd && is_in_word;
        ncmd++;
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
    for (;;) {
        if (p->overflow) { p->depth--; return; }
        next_tok(p, &t);
        switch (t.kind) {
            case TK_EOF:
                p->depth--;
                return;
            case TK_OVERFLOW:
                p->depth--;
                return;
            case TK_SEP:
                p->ops->on_list_sep(p->ctx, t.op);
                break;
            case TK_PIPE:
                p->ops->on_pipe(p->ctx);
                break;
            case TK_LPAREN:
                p->ops->on_sub_open(p->ctx, 0);
                parse_list(p, 1);
                p->ops->on_sub_close(p->ctx, 0);
                break;
            case TK_SUB_OPEN:
                p->ops->on_sub_open(p->ctx, 1);
                parse_list(p, 2);
                p->ops->on_sub_close(p->ctx, 1);
                break;
            case TK_RPAREN:
                if (stop == 1) { p->depth--; return; }
                break; /* case 模式等非匹配 ')'：忽略 */
            case TK_SUB_CLOSE:
                if (stop == 2) { p->depth--; return; }
                break;
            case TK_WORD:
            case TK_REDIR:
                unget_tok(p, &t);
                parse_simple(p);
                break;
            default:
                break;
        }
    }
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
