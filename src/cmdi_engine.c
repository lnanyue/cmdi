#include <ctype.h>
#include <stdbool.h>
#include <stdatomic.h>
#include <stdint.h>
#include <string.h>

#include "cmdi_eval.h"
#include "cmdi_parser.h"

#define SCORE_MEDIUM 60
#define SCORE_HIGH   100
#define SCORE_CRIT   150

static _Atomic uint64_t g_evals;
static _Atomic uint64_t g_levels[5];
static _Atomic uint64_t g_obfuscated;

static void eval_stream(const char *s, size_t len,
                        cmdi_result_t *out, int depth, bool force_escaped, int decode_depth);
static void merge_sub_result(EvalState *st, const cmdi_result_t *sub,
                             const char *fallback, uint16_t fallback_len, const char *reason);

static void raise_candidate(EvalState *st, uint16_t score, const char *reason,
                            const char *cmd, uint16_t cmd_len, uint8_t cat) {
    cmdi_result_t *o = st->out;
    if (score <= o->score) return;
    o->score = score;
    o->reason = reason;
    o->matched_category = cat;
    if (cmd && cmd_len) {
        uint16_t n = cmd_len < sizeof(o->matched_cmd) - 1 ? cmd_len : (uint16_t)(sizeof(o->matched_cmd) - 1);
        memcpy(o->matched_cmd, cmd, n);
        o->matched_cmd[n] = '\0';
    } else {
        o->matched_cmd[0] = '\0';
    }
}

static bool slot_name_is(const CmdiRule *slot, const char *name) {
    size_t nl = strlen(name);
    return slot->name_len == nl && memcmp(slot->name, name, nl) == 0;
}

static inline uint16_t fact_of_arg(const char *w, uint16_t len, uint8_t at) {
    switch (at) {
        case ARG_URL_IP:   return (uint16_t)(FACT_URL | (url_has_exec_ext(w, len) ? FACT_URL_EXEC : 0));
        case ARG_PATH_SYS: return FACT_PATH_SYS;
        case ARG_PATH_TMP: return FACT_PATH_TMP;
        case ARG_OPT_EXEC: return FACT_SCRIPT_OPT;
        case ARG_VAR_EXP:  return FACT_VAR;
        case ARG_GLOB:     return FACT_GLOB;
        default:           return 0;
    }
}

static uint16_t semantic_chain_score(const EvalState *st, const char **reason) {
    if ((st->cmd_caps & CAP_NET_DL) && (st->arg_facts & FACT_URL)) {
        if (st->arg_facts & FACT_PATH_TMP) {
            if (st->arg_facts & FACT_URL_EXEC) {
                *reason = "SEMANTIC_DOWNLOAD_EXEC_LAND";
                return 125;
            }
            *reason = "SEMANTIC_DOWNLOAD_LAND";
            return 110;
        }
        if (st->arg_facts & FACT_PATH_SYS) {
            *reason = "SEMANTIC_DOWNLOAD_SYS_TARGET";
            return 120;
        }
    }
    return 0;
}

static bool var_ident_ok(const char *t, uint16_t n) {
    if (n < 1 || n > CMDI_VAR_NAME_MAX - 1) return false;
    if (!(isalpha((unsigned char)t[0]) || t[0] == '_')) return false;
    for (uint16_t k = 1; k < n; k++) {
        unsigned char c = (unsigned char)t[k];
        if (!(isalnum(c) || c == '_')) return false;
    }
    return true;
}

static bool var_value_literal_ok(const char *v, uint16_t n) {
    if (n < 1 || n > CMDI_VAR_VAL_MAX - 1) return false;
    for (uint16_t k = 0; k < n; k++) {
        unsigned char c = (unsigned char)v[k];
        if (c <= 0x20 || c == 0x7F || strchr(";|&$`()<>\"'\\", (int)c) != NULL) return false;
    }
    return true;
}

static uint8_t var_slot(EvalState *st, const char *name, uint16_t nlen) {
    for (uint8_t i = 0; i < st->var_cnt; i++)
        if (st->vars[i].nlen == nlen && memcmp(st->vars[i].name, name, nlen) == 0) return i;
    if (st->var_cnt < CMDI_VAR_SLOTS) return st->var_cnt++;
    uint8_t slot = st->var_next;
    st->var_next = (uint8_t)((st->var_next + 1) % CMDI_VAR_SLOTS);
    return slot;
}

static void var_store(EvalState *st, const char *text, uint16_t len) {
    if (len < 3 || len >= CMDI_WBUF) return;
    uint16_t eq = 0;
    while (eq < len && text[eq] != '=') eq++;
    if (eq < 1 || eq + 1 >= len) return;
    if (!var_ident_ok(text, eq)) return;
    uint16_t vlen = (uint16_t)(len - eq - 1);
    if (!var_value_literal_ok(text + eq + 1, vlen)) return;
    uint8_t slot = var_slot(st, text, eq);
    memcpy(st->vars[slot].name, text, eq);
    st->vars[slot].nlen = (uint8_t)eq;
    memcpy(st->vars[slot].val, text + eq + 1, vlen);
    st->vars[slot].vlen = (uint8_t)vlen;
}

static bool var_ref_parse(const char *w, uint16_t len, size_t i,
                          size_t *ns, size_t *ne, bool *braced) {
    if (i + 1 >= len) return false;
    if (w[i + 1] == '{') {
        *braced = true;
        *ns = i + 2;
    } else if (isalpha((unsigned char)w[i + 1]) || w[i + 1] == '_') {
        *braced = false;
        *ns = i + 1;
    } else {
        return false;
    }
    size_t b = *ns, e = b;
    size_t lim = b + CMDI_VAR_NAME_MAX - 1;
    if (*braced) {
        while (e < len && w[e] != '}' && e < lim) e++;
    } else {
        while (e < len && e < lim && (isalnum((unsigned char)w[e]) || w[e] == '_')) e++;
    }
    *ne = e;
    return true;
}

static bool var_lookup(const EvalState *st, const char *name, size_t nlen,
                       const char **val, size_t *vl) {
    for (uint8_t k = 0; nlen > 0 && k < st->var_cnt; k++) {
        if (st->vars[k].nlen == nlen && memcmp(st->vars[k].name, name, nlen) == 0) {
            *val = st->vars[k].val;
            *vl = st->vars[k].vlen;
            return true;
        }
    }
    return false;
}

static bool var_expand(const EvalState *st, const char *w, uint16_t len, uint16_t flags,
                       char *out, size_t cap, size_t *out_len) {
    if (st->var_cnt == 0 || !(flags & CMP_WF_VAR) || (flags & CMP_WF_SQUOTE)) return false;
    size_t n = 0, i = 0;
    bool changed = false;
    while (i < len) {
        if (w[i] == '$' && i + 1 < len) {
            size_t ns = 0, ne = 0;
            bool braced = false;
            const char *val = NULL;
            size_t vl = 0;
            if (var_ref_parse(w, len, i, &ns, &ne, &braced) &&
                var_lookup(st, w + ns, ne - ns, &val, &vl) &&
                (!braced || (ne < len && w[ne] == '}'))) {
                if (n + vl >= cap) return false;
                memcpy(out + n, val, vl);
                n += vl;
                changed = true;
                i = braced ? ne + 1 : ne;
                continue;
            }
        }
        if (n + 1 >= cap) return false;
        out[n++] = w[i++];
    }
    if (!changed) return false;
    out[n] = '\0';
    *out_len = n;
    return true;
}

static void pipe_lit_put(EvalState *st, const char *s, uint16_t len, bool esc) {
    char tmp[CMDI_WBUF];
    if (esc && len) {
        size_t dl = unescape_simple(s, len, tmp, sizeof tmp);
        s = tmp;
        len = (uint16_t)dl;
    }
    if (len == 0 || (size_t)st->pipe_out_len + len >= sizeof st->pipe_lit) return;
    memcpy(st->pipe_lit + st->pipe_out_len, s, len);
    st->pipe_out_len = (uint16_t)(st->pipe_out_len + len);
}

static bool echo_opt_word(const char *w, uint16_t len) {
    if (len < 2 || w[0] != '-' || w[1] == '-') return false;
    for (uint16_t i = 1; i < len; i++)
        if (w[i] != 'n' && w[i] != 'e' && w[i] != 'E') return false;
    return true;
}

static bool printf_literal(EvalState *st) {
    uint16_t i = st->pfmt_pos, seg = i;
    while (i < st->pfmt_len) {
        if (st->pfmt[i] != '%') { i++; continue; }
        if (i + 1 < st->pfmt_len && st->pfmt[i + 1] == '%') {
            pipe_lit_put(st, st->pfmt + seg, (uint16_t)(i - seg), true);
            pipe_lit_put(st, "%", 1, false);
            i = (uint16_t)(i + 2);
            seg = i;
            continue;
        }
        pipe_lit_put(st, st->pfmt + seg, (uint16_t)(i - seg), true);
        st->pfmt_pos = (uint8_t)i;
        return true;
    }
    pipe_lit_put(st, st->pfmt + seg, (uint16_t)(i - seg), true);
    st->pfmt_pos = (uint8_t)i;
    return false;
}

static uint16_t pfmt_skip_digits(const EvalState *st, uint16_t i) {
    while (i < st->pfmt_len && st->pfmt[i] >= '0' && st->pfmt[i] <= '9') i++;
    return i;
}

static bool printf_conv(EvalState *st) {
    uint16_t i = st->pfmt_pos;
    if (i < st->pfmt_len && st->pfmt[i] == '%') i++;
    while (i < st->pfmt_len && memchr("-+ #0", st->pfmt[i], 5)) i++;
    i = pfmt_skip_digits(st, i);
    if (i < st->pfmt_len && st->pfmt[i] == '.') i = pfmt_skip_digits(st, (uint16_t)(i + 1));
    while (i < st->pfmt_len && (st->pfmt[i] == 'l' || st->pfmt[i] == 'h' || st->pfmt[i] == 'L')) i++;
    bool esc = false;
    if (i < st->pfmt_len) {
        esc = (st->pfmt[i] == 'b');
        i++;
    }
    st->pfmt_pos = (uint8_t)i;
    return esc;
}

static void printf_arg(EvalState *st, const char *w, uint16_t len) {
    if (!st->pfmt_on || st->pfmt_len == 0) return;
    if (st->pfmt_pos >= st->pfmt_len) st->pfmt_pos = 0;
    bool at_conv = (st->pfmt[st->pfmt_pos] == '%') || printf_literal(st);
    if (at_conv) pipe_lit_put(st, w, len, printf_conv(st));
}

static void printf_flush(EvalState *st) {
    if (!st->pfmt_on) return;
    while (printf_literal(st)) printf_conv(st);
    st->pfmt_on = false;
    st->pfmt_len = 0;
    st->pfmt_pos = 0;
}

static void pipe_append(EvalState *st, const char *w, uint16_t len) {
    if (!st->cur_producer || len == 0) return;
    if (len > 1 && w[0] == '-') {
        if (st->cur_printf ? (len == 2 && w[1] == '-') : echo_opt_word(w, len)) return;
    }
    if (st->cur_printf) {
        if (!st->pfmt_set) {
            st->pfmt_set = true;
            if (len < sizeof st->pfmt) {
                memcpy(st->pfmt, w, len);
                st->pfmt_len = (uint8_t)len;
                st->pfmt_pos = 0;
                st->pfmt_on = true;
                if (!printf_literal(st)) st->pfmt_on = false;
            } else {
                pipe_lit_put(st, w, len, true);
            }
        } else {
            printf_arg(st, w, len);
        }
        return;
    }
    if (st->pipe_out_len) pipe_lit_put(st, " ", 1, false);
    pipe_lit_put(st, w, len, false);
}

static void decoder_note_base64(EvalState *st, const char *w, uint16_t len) {
    if (w[1] == '-') {
        if (len == 8 && cmdi_ci_eq(w, "--decode", 8)) st->pipe_dec = PIPE_DEC_B64;
        else if (len == 6 && cmdi_ci_eq(w, "--wrap", 6)) st->dec_expect_val = true;
    } else if (len == 2 && w[1] == 'w') {
        st->dec_expect_val = true;
    } else {
        for (uint16_t k = 1; k < len; k++)
            if (w[k] == 'd' || w[k] == 'D') { st->pipe_dec = PIPE_DEC_B64; break; }
    }
}

static void decoder_note_xxd(EvalState *st, const char *w, uint16_t len) {
    for (uint16_t k = 1; k < len; k++) {
        char c = w[k];
        if (c == 'r') st->pipe_dec = PIPE_DEC_HEX;
        else if (c == 'c' || c == 'g' || c == 'l' || c == 's' || c == 'o' || c == 'n') {
            if (k == (uint16_t)(len - 1)) st->dec_expect_val = true;
            break;
        }
    }
}

static void decoder_note_openssl_flags(EvalState *st, const char *w, uint16_t len) {
    uint8_t f = 0;
    if (len == 2 && memchr("dD", w[1], 2)) f = 1;
    else if (len == 2 && memchr("aA", w[1], 2)) f = 2;
    else if (len == 8 && cmdi_ci_eq(w, "-decrypt", 8)) f = 1;
    else if (len == 7 && cmdi_ci_eq(w, "-base64", 7)) f = 2;
    else if (len == 4 && cmdi_ci_eq(w, "-out", 4)) st->dec_expect_val = true;
    st->openssl_flags |= f;
    if ((st->openssl_flags & 3u) == 3u) st->pipe_dec = PIPE_DEC_B64;
}

static void decoder_note_opt(EvalState *st, const char *w, uint16_t len) {
    if (st->pipe_dec != PIPE_DEC_NONE || (len == 2 && w[1] == '-')) return;
    if (st->dec_cmd == DEC_CMD_BASE64) decoder_note_base64(st, w, len);
    else if (st->dec_cmd == DEC_CMD_XXD) decoder_note_xxd(st, w, len);
    else if (st->dec_cmd == DEC_CMD_OPENSSL) decoder_note_openssl_flags(st, w, len);
}

static void decoder_note_arg(EvalState *st, const char *w, uint16_t len) {
    if (len == 0 || st->dec_cmd == DEC_CMD_NONE) return;
    if (st->dec_expect_val) { st->dec_expect_val = false; return; }
    if (st->dec_cmd == DEC_CMD_INTERP) {
        if (st->pipe_dec == PIPE_DEC_NONE && len >= 12 && inline_b64_hint(w, len))
            st->pipe_dec = PIPE_DEC_B64;
        return;
    }
    if (w[0] != '-' || len == 1) {
        if (st->dec_cmd == DEC_CMD_OPENSSL) {
            if (len == 6 && cmdi_ci_eq(w, "base64", 6)) st->openssl_flags |= 2;
        } else {
            st->dec_file_in = true;
        }
        return;
    }
    if (st->dec_cmd == DEC_CMD_OPENSSL && len == 3 && cmdi_ci_eq(w, "-in", 3)) {
        st->dec_file_in = true; st->dec_expect_val = true; return;
    }
    decoder_note_opt(st, w, len);
}

static void pipe_unit_effect(EvalState *st) {
    if (st->cur_producer) { printf_flush(st); return; }
    if (st->pipe_dec != PIPE_DEC_NONE && !st->dec_file_in && st->pipe_in_len > 0) {
        char tmp[CMDI_WBUF];
        size_t dl = 0;
        if (st->pipe_dec == PIPE_DEC_B64)
            dl = b64_decode_text(st->pipe_lit, st->pipe_in_len, tmp, sizeof tmp);
        else if (st->pipe_dec == PIPE_DEC_HEX)
            dl = hex_decode_text(st->pipe_lit, st->pipe_in_len, tmp, sizeof tmp);
        if (dl > 0 && dl < sizeof st->pipe_lit) {
            memcpy(st->pipe_lit, tmp, dl);
            st->pipe_out_len = (uint16_t)dl;
            st->syntax |= (st->pipe_dec == PIPE_DEC_HEX) ? CMDI_SYN_HEX_DECODE : CMDI_SYN_BASE64;
        } else {
            st->pipe_out_len = 0;
        }
        return;
    }
    st->pipe_out_len = 0;
    if (st->cur_cat == CAT_EXEC_INTERP && st->pipe_in_len > 0 && !st->cur_has_script &&
        st->depth < CMDI_MAX_NEST_DEPTH) {
        cmdi_result_t sub;
        eval_stream(st->pipe_lit, st->pipe_in_len, &sub, st->depth + 1, true, st->decode_depth);
        if (sub.score >= 60) merge_sub_result(st, &sub, st->pipe_lit, st->pipe_in_len, "PIPE_LITERAL_SCRIPT");
    }
}

static void reset_flow(EvalState *st) {
    st->cur_producer = st->cur_printf = st->cur_has_script = false;
    st->dec_cmd = DEC_CMD_NONE;
    st->pipe_dec = PIPE_DEC_NONE;
    st->openssl_flags = 0;
    st->dec_file_in = st->dec_expect_val = false;
    st->pfmt_set = st->pfmt_on = false;
    st->pfmt_len = st->pfmt_pos = 0;
}

static bool expects_script_first_arg(const CmdiRule *slot) {
    static const char *const NAMES[] = {"eval", "iex", "invoke-expression",
                                        "awk", "gawk", "mawk", "nawk"};
    for (size_t i = 0; i < sizeof(NAMES) / sizeof(NAMES[0]); i++)
        if (slot_name_is(slot, NAMES[i])) return true;
    for (size_t i = 0; i < CMDI_EXEC_SINK_COUNT; i++)
        if (slot_name_is(slot, CMDI_EXEC_SINKS[i].name)) return true;
    return false;
}

static bool is_powershell(const CmdiRule *slot) {
    return slot_name_is(slot, "powershell") || slot_name_is(slot, "pwsh");
}

static bool bare_cmd_exempt(const CmdiRule *slot) {
    static const char *const NAMES[] = {"id", "whoami", "uname", "printenv"};
    for (size_t i = 0; i < sizeof NAMES / sizeof NAMES[0]; i++)
        if (slot_name_is(slot, NAMES[i])) return true;
    return false;
}

static void start_unit(EvalState *st, const CmdiRule *slot, bool force_escaped, bool name_obf) {
    st->cur_cmd = slot;
    st->cur_unknown = false;
    st->unk_name_ok = false;
    st->unk_tier = 0;
    st->unk_script_next = false;
    st->unk_name_len = 0;
    st->cur_cat = slot->category;
    st->var_cmd = false;
    st->glob_cmd = false;
    st->cmd_caps = caps_of_cat(slot->category);
    st->arg_facts = 0;
    reset_flow(st);
    st->cur_producer = slot_name_is(slot, "echo") || (st->cur_printf = slot_name_is(slot, "printf"));
    if (slot_name_is(slot, "base64")) st->dec_cmd = DEC_CMD_BASE64;
    else if (slot_name_is(slot, "xxd")) st->dec_cmd = DEC_CMD_XXD;
    else if (slot_name_is(slot, "openssl")) st->dec_cmd = DEC_CMD_OPENSSL;
    else if (slot->category == CAT_EXEC_INTERP) st->dec_cmd = DEC_CMD_INTERP;
    st->pipe_out_len = 0;
    uint16_t base = slot->base;

    if (!name_obf && !st->escaped && !force_escaped &&
        !(st->sole_input && base >= SCORE_MEDIUM && bare_cmd_exempt(slot)))
        base = (uint16_t)(base / CMDI_STANDALONE_DIV);
    st->cur_base = base;
    st->max_tier = 0;
    for (uint8_t k = 0; k < st->pending_arg_cnt; k++) {
        uint8_t tier = slot->weight[st->pending_arg_types[k]];
        if (tier > st->max_tier) st->max_tier = tier;
    }
    if (st->pending_tier_floor > st->max_tier) st->max_tier = st->pending_tier_floor;
    st->pending_arg_cnt = 0;
    st->pending_tier_floor = 0;
    st->pending_script = expects_script_first_arg(slot);
    st->pending_decode = false;
}

static void flush_known_cmd(EvalState *st) {
    uint16_t unit = st->cur_base;
    unit = (uint16_t)(unit + cmdi_cfg.weight_lut[st->max_tier & 3u]);
    uint16_t adj = 0;
    if (st->prev_cat != CAT_NONE && st->cur_cat != CAT_NONE)
        adj = cmdi_cfg.adj_matrix[st->prev_cat][st->cur_cat];
    unit = (uint16_t)(unit + adj);

    if (st->sub_depth > 0) unit = (uint16_t)(unit + 30);
    const char *name = st->cur_cmd->name;
    raise_candidate(st, unit, adj ? "ADJACENCY_CHAIN_MATCH" : "CMD_ARG_MATRIX_MATCH",
                    name, st->cur_cmd->name_len, st->cur_cat);

    const char *sem_reason = NULL;
    uint16_t sem = semantic_chain_score(st, &sem_reason);
    if (sem) raise_candidate(st, sem, sem_reason, name, st->cur_cmd->name_len, st->cur_cat);

    pipe_unit_effect(st);

    if (st->cur_cat != CAT_NONE && st->cur_cat != CAT_PASSTHROUGH) st->prev_cat = st->cur_cat;
    st->cur_cmd = NULL;
    st->cur_base = 0;
    st->max_tier = 0;
    st->pending_script = false;
    st->pending_decode = false;
}

static void flush_unknown_cmd(EvalState *st) {

    if (st->unk_tier > 0) {
        uint16_t s;
        if (st->escaped || st->sub_depth > 0 || st->glob_cmd) {
            s = (uint16_t)(20u + cmdi_cfg.weight_lut[st->unk_tier & 3u]);
            raise_candidate(st, s, "UNKNOWN_CMD_SENSITIVE_ARG", st->unk_name, st->unk_name_len, CAT_NONE);
        } else {
            s = (uint16_t)((cmdi_cfg.weight_lut[st->unk_tier & 3u] * 5u) / 8u);
            raise_candidate(st, s, "UNKNOWN_CMD_STANDALONE_ARG", st->unk_name, st->unk_name_len, CAT_NONE);
        }
        st->syntax |= CMDI_SYN_UNKNOWN_CMD;
    }
    st->cur_unknown = false;
    st->unk_name_ok = false;
    st->unk_tier = 0;
    st->unk_script_next = false;
    st->unk_name_len = 0;
    st->pipe_out_len = 0;
}

static void flush_pending_redir(EvalState *st) {

    bool sensitive = false;
    uint8_t tier = 0;
    for (uint8_t k = 0; k < st->pending_arg_cnt; k++) {
        uint8_t at = st->pending_arg_types[k];
        if (at == ARG_PATH_SYS) { sensitive = true; tier = 3; }
        else if (!sensitive) {
            uint8_t t = (at == ARG_URL_IP || at == ARG_VAR_EXP) ? 2 : (at == ARG_GLOB) ? 1 : 0;
            if (t > tier) tier = t;
        }
    }
    if (sensitive) {
        uint16_t s = (uint16_t)(cmdi_cfg.redirect_base + cmdi_cfg.weight_lut[tier & 3u]);
        raise_candidate(st, s, "REDIRECT_SENSITIVE_PATH", NULL, 0, CAT_NONE);
    }
}

static void reset_unit(EvalState *st) {
    st->pending_arg_cnt = 0;
    st->pending_tier_floor = 0;
    st->pending_script = false;
    st->pending_decode = false;
    st->var_cmd = false;
    st->glob_cmd = false;
    st->cur_unknown = false;
    st->unk_name_ok = false;
    st->unk_tier = 0;
    st->unk_script_next = false;
    st->unk_name_len = 0;
    st->arg_facts = 0;
    st->cmd_caps = 0;
    reset_flow(st);
}

static void flush_unit(EvalState *st) {
    if (st->cur_cmd) flush_known_cmd(st);
    else if (st->cur_unknown) flush_unknown_cmd(st);
    else if (st->pending_arg_cnt > 0 || st->pending_tier_floor > 0) flush_pending_redir(st);
    reset_unit(st);
}

static bool handle_brace_cmd(EvalState *st, const char *w, uint16_t len) {

    if (len < 3 || w[0] != '{' || w[len - 1] != '}') return false;
    uint16_t e = 1;
    while (e < len - 1 && w[e] != ',') e++;
    if (e >= len - 1) return false;

    char norm[64]; size_t nl = 0;
    if (!normalize_cmd(w + 1, (uint16_t)(e - 1), norm, sizeof norm, &nl)) return false;
    const CmdiRule *slot = cmdi_rule_lookup(norm, nl);
    if (!slot) return false;

    st->global_obf |= OBF_BRACE_EXPAND;
    start_unit(st, slot, true, true);

    uint16_t p = (uint16_t)(e + 1);
    while (p < len - 1) {
        uint16_t q = p;
        while (q < len - 1 && w[q] != ',') q++;
        if (q > p) {
            uint8_t at = classify_arg(w + p, (uint16_t)(q - p), 0);
            st->arg_facts |= fact_of_arg(w + p, (uint16_t)(q - p), at);
            uint8_t tier = tier_of(st->cur_cmd, at);
            if (tier > st->max_tier) st->max_tier = tier;
        }
        p = (uint16_t)(q + 1);
    }
    return true;
}

static void merge_sub_result(EvalState *st, const cmdi_result_t *sub,
                             const char *fallback, uint16_t fallback_len, const char *reason) {
    if (sub->score == 0) return;
    uint16_t combined = (uint16_t)(sub->score +
        cmdi_cfg.adj_matrix[st->cur_cat][sub->matched_category]);
    uint16_t namelen = sub->matched_cmd[0] ? (uint16_t)strlen(sub->matched_cmd) : fallback_len;
    const char *name = sub->matched_cmd[0] ? sub->matched_cmd : fallback;
    raise_candidate(st, combined, reason, name, namelen, sub->matched_category);
    st->out->obfusc |= sub->obfusc;
    st->syntax |= sub->syntax;
}

static void try_quoted_shell_fragment(EvalState *st, const char *w, uint16_t len, bool quoted) {
    if (!quoted || len < 4 || st->depth >= CMDI_MAX_NEST_DEPTH) return;
    bool sep_like = false;
    for (uint16_t k = 0; k < len; k++) {
        char ch = w[k];
        if (ch == ';' || ch == '`' || ch == '|' || (ch == '$' && k + 1 < len && w[k + 1] == '(')) {
            sep_like = true;
            break;
        }
    }
    if (!sep_like) return;
    cmdi_result_t sub;
    eval_stream(w, len, &sub, st->depth + 1, true, st->decode_depth);
    if (sub.score >= 60) merge_sub_result(st, &sub, w, len, "QUOTED_SHELL_STRING");
}

static void eval_escaped_construct(EvalState *st, const char *w, uint16_t len) {
    if (len < 5 || len > CMDI_WBUF - 1 || st->depth >= CMDI_MAX_NEST_DEPTH) return;
    if (!memchr(w, '\\', len)) return;
    char dec[CMDI_WBUF];
    size_t dl = decode_backslash_escapes(w, len, dec, sizeof dec);
    if (dl < 4) return;
    cmdi_result_t sub;
    eval_stream(dec, dl, &sub, st->depth + 1, true, st->decode_depth);
    if (sub.score >= 60) {
        st->syntax |= CMDI_SYN_ESCAPE_DECODE;
        merge_sub_result(st, &sub, dec, (uint16_t)dl, "ESCAPE_DECODED_COMMAND");
    }
}

static void eval_cmd_word(EvalState *st, const char *w, uint16_t len, uint16_t flags,
                          uint8_t wobf, bool isvar, const char *raw, uint16_t rawlen);

static const CmdiRule *resolve_cmd_slot(const char *norm, size_t nl) {
    const char *key = norm;
    size_t keylen = nl;
    if (nl > 5 && memcmp(norm, "mkfs.", 5) == 0) { key = "mkfs"; keylen = 4; }
    const CmdiRule *slot = cmdi_rule_lookup(key, keylen);
    if (slot) return slot;

    for (size_t f = 0; f < CMDI_EXEC_SINK_COUNT; f++) {
        const char *fn = CMDI_EXEC_SINKS[f].name;
        size_t fl = strlen(fn);
        if (nl <= fl || memcmp(norm + nl - fl, fn, fl) != 0) continue;
        char prev = norm[nl - fl - 1];
        if (prev != ':' && prev != '.' && prev != '=' && prev != '(') continue;
        slot = cmdi_rule_lookup(fn, fl);
        if (slot) return slot;
    }
    return NULL;
}

static const CmdiRule *eval_resolve_cmd(EvalState *st, const char *w, uint16_t len,
                                        uint16_t flags, bool splice, bool ansi, bool *name_obf) {
    char norm[64];
    size_t nl = 0;
    if (!normalize_cmd(w, len, norm, sizeof norm, &nl)) return NULL;
    const CmdiRule *slot = resolve_cmd_slot(norm, nl);
    if (!slot) return NULL;
    *name_obf = false;
    if (ansi) { *name_obf = true; st->syntax |= CMDI_SYN_ANSI_DECODE; }
    else if (splice) { *name_obf = true; st->syntax |= CMDI_SYN_VAR_SPLICE; }
    if (flags & (CMP_WF_QSPLIT | CMP_WF_ESCAPE | CMP_WF_LINE_CONT)) *name_obf = true;
    return slot;
}

static bool cmd_feat_allows(uint32_t feat, bool splice, bool ansi) {
    if (splice && !(feat & CMDI_FEAT_VAR_SPLICE)) return false;
    if (ansi && !(feat & CMDI_FEAT_ANSI_DECODE)) return false;
    return true;
}

static bool eval_cmd_var_propagate(EvalState *st, const char *w, uint16_t len, uint16_t flags,
                                   uint8_t wobf, const char *raw, uint16_t rawlen) {
    if (!(flags & CMP_WF_VAR)) return false;
    char vb[CMDI_WBUF];
    size_t vl = 0;
    const char *src = (raw && rawlen) ? raw : w;
    uint16_t slen = (raw && rawlen) ? rawlen : len;
    if (!var_expand(st, src, slen, flags, vb, sizeof vb, &vl)) return false;
    st->syntax |= CMDI_SYN_VAR_EXPAND;
    eval_cmd_word(st, vb, (uint16_t)vl,
                  (uint16_t)(flags & ~(CMP_WF_VAR | CMP_WF_VAR_ONLY)),
                  wobf, true, NULL, 0);
    return true;
}

static bool obf_escape_word_ok(const char *w, uint16_t len) {
    if (len < 3 || len > 16) return false;
    if (memchr(w, ':', len) || memchr(w, '/', len) || memchr(w, '.', len)) return false;
    for (uint16_t k = 0; k < len; k++)
        if (!isalpha((unsigned char)w[k])) return false;
    return true;
}

static bool obf_strong_simple(const char *w, uint16_t len, uint16_t flags, uint8_t wobf) {
    if ((wobf & OBF_ANSI_C) != 0) return true;
    if ((wobf & OBF_QUOTE_SPLIT) != 0 && (flags & CMP_WF_QSPLIT2) != 0) return true;
    return (wobf & OBF_ESCAPE) != 0 && (flags & CMP_WF_ESC2) != 0 &&
           obf_escape_word_ok(w, len);
}

static bool obf_quote_cmdlike(const char *w, uint16_t len) {
    if (len < 3 || len > 32) return false;
    uint16_t alpha = 0;
    for (uint16_t k = 0; k < len; k++) {
        unsigned char ch = (unsigned char)w[k];
        if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')) alpha++;
        else if (!((ch >= '0' && ch <= '9') || ch == '_' || ch == '-' ||
                   ch == '.' || ch == '/')) return false;
    }
    return (uint16_t)(alpha * 2u) >= len;
}

static bool obf_cmd_strong(const char *w, uint16_t len, uint16_t flags, uint8_t wobf) {
    if (!obf_strong_simple(w, len, flags, wobf)) return false;

    if (w[len - 1] == ':') return false;
    if ((wobf & OBF_QUOTE_SPLIT) && !(wobf & OBF_ANSI_C)) return obf_quote_cmdlike(w, len);
    return true;
}

static void eval_unknown_cmd_word(EvalState *st, const char *w, uint16_t len,
                                  uint16_t flags, uint8_t wobf) {

    if (is_code_exec_sink(w, len))
        raise_candidate(st, 70, "CODE_EXEC_SINK", w, len, CAT_EXEC_INTERP);
    if (st->escaped && obf_cmd_strong(w, len, flags, wobf))
        raise_candidate(st, cmdi_cfg.obf_unknown_cmd,
                        "ESCAPED_OBFUSCATED_UNKNOWN_CMD", w, len, CAT_NONE);

    st->cur_unknown = true;
    st->cur_cat = CAT_NONE;
    st->cmd_caps = 0;
    st->arg_facts = 0;
    st->pipe_out_len = 0;
    reset_flow(st);
    st->unk_name_ok = unknown_name_ok(w, len);
    st->glob_cmd = (flags & CMP_WF_GLOB) != 0 && w[0] == '/' && st->unk_name_ok;
    st->unk_tier = 0;
    st->unk_script_next = false;
    uint16_t nl = len < sizeof(st->unk_name) - 1 ? len : (uint16_t)(sizeof(st->unk_name) - 1);
    memcpy(st->unk_name, w, nl);
    st->unk_name[nl] = '\0';
    st->unk_name_len = (uint8_t)nl;
}

static void eval_cmd_word(EvalState *st, const char *w, uint16_t len, uint16_t flags,
                          uint8_t wobf, bool isvar, const char *raw, uint16_t rawlen) {
    st->var_cmd = false;
    if (eval_cmd_var_propagate(st, w, len, flags, wobf, raw, rawlen)) return;
    if (len == 0) {
        if (flags & CMP_WF_VAR) st->var_cmd = true;
        return;
    }
    if (handle_brace_cmd(st, w, len)) return;
    if (len == 1 && (w[0] == '{' || w[0] == '}') &&
        !(flags & (CMP_WF_DQUOTE | CMP_WF_SQUOTE))) return;

    try_quoted_shell_fragment(st, w, len,
                              (flags & (CMP_WF_DQUOTE | CMP_WF_SQUOTE | CMP_WF_QSPLIT)) != 0);

    const uint32_t feat = cmdi_cfg.feat_flags;
    if ((flags & CMP_WF_WINVAR) && (feat & CMDI_FEAT_WIN_VAR)) st->syntax |= CMDI_SYN_WIN_VAR;

    bool splice = isvar && (flags & CMP_WF_ANSI_C) == 0;
    bool ansi   = (flags & CMP_WF_ANSI_C) != 0;
    if (cmd_feat_allows(feat, splice, ansi)) {
        bool name_obf = false;
        const CmdiRule *slot = eval_resolve_cmd(st, w, len, flags, splice, ansi, &name_obf);
        if (slot) {
            start_unit(st, slot, false, name_obf);
            return;
        }
    }
    eval_unknown_cmd_word(st, w, len, flags, wobf);
}

static bool arg_var_expand(EvalState *st, const char **pw, uint16_t *plen, uint16_t *pflags,
                           uint8_t *pwobf, bool *pisvar, const char *raw, uint16_t rawlen,
                           char *vb, size_t vbsz) {
    if (!(*pflags & CMP_WF_VAR)) return false;
    size_t vl = 0;
    const char *src = (raw && rawlen) ? raw : *pw;
    uint16_t slen = (raw && rawlen) ? rawlen : *plen;
    if (!var_expand(st, src, slen, *pflags, vb, vbsz, &vl)) return false;
    st->syntax |= CMDI_SYN_VAR_EXPAND;
    *pw = vb;
    *plen = (uint16_t)vl;
    *pflags = (uint16_t)(*pflags & ~(CMP_WF_VAR | CMP_WF_VAR_ONLY));
    *pwobf = word_obf(*pflags);
    *pisvar = false;
    return true;
}

static bool arg_maybe_sensitive(const char *w, uint16_t len) {
    if (w[0] == '/') return true;
    if (len >= 3 && isalpha((unsigned char)w[0]) && w[1] == ':' &&
        (w[2] == '\\' || w[2] == '/')) return true;
    if (len >= 7 && cmdi_ci_eq(w, "http://", 7)) return true;
    return len >= 8 && cmdi_ci_eq(w, "https://", 8);
}

static void unknown_arg_accum(EvalState *st, const char *w, uint16_t len, bool isvar) {
    uint8_t at = classify_arg(w, len, isvar);
    uint8_t t = unknown_arg_tier(w, len, at);
    uint8_t flr = arg_tier_floor(w, len, at);
    if (flr > t) t = flr;
    if (t > st->unk_tier) st->unk_tier = t;
}

static void unknown_arg_script(EvalState *st, const char *w, uint16_t len) {
    if (w[0] == '-' && len > 1) return;
    st->unk_script_next = false;
    if (st->depth >= CMDI_MAX_NEST_DEPTH) return;
    cmdi_result_t sub;
    eval_stream(w, len, &sub, st->depth + 1, true, st->decode_depth);
    if (sub.score >= 60) merge_sub_result(st, &sub, w, len, "UNKNOWN_CMD_SCRIPT_ARG");
}

static void eval_unknown_arg(EvalState *st, const char *w, uint16_t len, bool isvar) {
    if (st->cur_unknown) {
        if (st->unk_script_next) {
            unknown_arg_script(st, w, len);
        } else if (is_script_opt(w, len)) {
            st->unk_script_next = true;
        } else if (st->unk_name_ok && len >= 3 && !isvar && arg_maybe_sensitive(w, len)) {

            unknown_arg_accum(st, w, len, isvar);
        }
        return;
    }
    if (st->var_cmd && (cmdi_cfg.feat_flags & CMDI_FEAT_VAR_CMD)) {

        uint8_t at = classify_arg(w, len, isvar);
        if (at == ARG_PATH_SYS || at == ARG_OPT_EXEC || at == ARG_URL_IP) {
            st->syntax |= CMDI_SYN_VAR_CMD;
            raise_candidate(st, 95, "VARIABLE_COMMAND", NULL, 0, CAT_NONE);
        }
    }
}

static void arg_encoded_payload(EvalState *st, const char *w, uint16_t len) {
    st->pending_decode = false;
    uint8_t maxd = cmdi_cfg.decode_max_depth;
    if (!(cmdi_cfg.feat_flags & CMDI_FEAT_BASE64_ENC) || maxd == 0 || (w[0] == '-' && len > 1))
        return;
    if (st->decode_depth >= maxd) {
        st->syntax |= CMDI_SYN_DECODE_DEPTH;
        return;
    }
    char dec[768];
    size_t dl = b64_decode_text(w, len, dec, sizeof dec);
    if (dl == 0) return;
    st->syntax |= CMDI_SYN_BASE64;
    if (st->depth >= CMDI_MAX_NEST_DEPTH) return;
    cmdi_result_t sub;
    eval_stream(dec, dl, &sub, st->depth + 1, true, st->decode_depth + 1);
    merge_sub_result(st, &sub, w, len, "DECODED_ENCODED_COMMAND");
}

static bool arg_encoded_block(EvalState *st, const char *w, uint16_t len) {
    if (st->cur_cat == CAT_EXEC_INTERP && is_powershell(st->cur_cmd) &&
        is_powershell_encoded_opt(w, len)) {
        raise_candidate(st, cmdi_cfg.encoded_score, "ENCODED_POWERSHELL_COMMAND",
                        w, len, CAT_EXEC_INTERP);
        st->pending_decode = true;
        st->pending_script = false;
        return true;
    }
    if (st->pending_decode) {
        arg_encoded_payload(st, w, len);
        return true;
    }
    return false;
}

static void arg_script_payload(EvalState *st, const char *w, uint16_t len) {
    st->pending_script = false;
    st->cur_has_script = true;
    if (st->depth < CMDI_MAX_NEST_DEPTH) {
        cmdi_result_t sub;
        eval_stream(w, len, &sub, st->depth + 1, true, st->decode_depth);
        merge_sub_result(st, &sub, w, len, "NESTED_SCRIPT_CHAIN");
    } else {
        raise_candidate(st, 130, "NESTED_SCRIPT_DEPTH_LIMIT", w, len, st->cur_cat);
    }
}

static void arg_script_block(EvalState *st, const char *w, uint16_t len) {
    bool is_sw = false;
    if (st->cur_cat == CAT_EXEC_INTERP && is_script_opt(w, len)) {
        st->pending_script = true;
        is_sw = true;
    }
    if (!is_sw && st->pending_script && !(w[0] == '-' && len > 1))
        arg_script_payload(st, w, len);
}

static bool arg_wrapper_unwrap(EvalState *st, const char *w, uint16_t len,
                               uint16_t flags, bool isvar) {
    char norm[64];
    size_t nl = 0;
    if (!normalize_cmd(w, len, norm, sizeof norm, &nl)) return false;
    const CmdiRule *slot = cmdi_rule_lookup(norm, nl);
    if (!slot || slot->category == CAT_EXEC_DIRECT) return false;
    bool name_obf = isvar || (flags & (CMP_WF_ANSI_C | CMP_WF_QSPLIT)) != 0;
    flush_unit(st);
    start_unit(st, slot, true, name_obf);
    return true;
}

static void arg_add_tier(EvalState *st, const char *w, uint16_t len, bool isvar) {
    uint8_t at = classify_arg(w, len, isvar);
    st->arg_facts |= fact_of_arg(w, len, at);
    uint8_t tier = tier_of(st->cur_cmd, at);
    uint8_t flr = arg_tier_floor(w, len, at);
    if (flr > tier) tier = flr;
    if (tier > st->max_tier) st->max_tier = tier;
}

static void eval_arg_word(EvalState *st, const char *w, uint16_t len, uint16_t flags,
                          uint8_t wobf, bool isvar, const char *raw, uint16_t rawlen) {
    char vb[CMDI_WBUF];
    arg_var_expand(st, &w, &len, &flags, &wobf, &isvar, raw, rawlen, vb, sizeof vb);
    if (is_locally_suppressed(w, len, st, wobf)) return;
    if (wobf) st->global_obf |= wobf;
    if ((flags & CMP_WF_WINVAR) && (cmdi_cfg.feat_flags & CMDI_FEAT_WIN_VAR))
        st->syntax |= CMDI_SYN_WIN_VAR;

    if (st->cur_cmd) {
        pipe_append(st, w, len);
        decoder_note_arg(st, w, len);
    }

    if (is_code_exec_sink(w, len))
        raise_candidate(st, 70, "CODE_EXEC_SINK", w, len, CAT_EXEC_INTERP);

    eval_escaped_construct(st, w, len);
    try_quoted_shell_fragment(st, w, len, (flags & (CMP_WF_DQUOTE | CMP_WF_SQUOTE)) != 0);

    if (!st->cur_cmd) {
        eval_unknown_arg(st, w, len, isvar);
        return;
    }
    if (arg_encoded_block(st, w, len)) return;
    arg_script_block(st, w, len);
    if (st->cur_cat == CAT_EXEC_DIRECT && !(w[0] == '-' && len > 1) &&
        arg_wrapper_unwrap(st, w, len, flags, isvar))
        return;
    arg_add_tier(st, w, len, isvar);
}

static inline void boundary(EvalState *st, bool pipe) {
    flush_unit(st);
    if (pipe) {
        st->pipe_in_len = st->pipe_out_len;
        st->pipe_out_len = 0;
    } else {
        st->pipe_in_len = 0;
        st->pipe_out_len = 0;
    }
    st->escaped = true;
}
static void ev_list_sep(void *ctx, uint8_t kind) { (void)kind; boundary((EvalState *)ctx, false); }
static void ev_pipe(void *ctx) { boundary((EvalState *)ctx, true); }
static void ev_sub_open(void *ctx, uint8_t kind) {
    EvalState *st = (EvalState *)ctx;

    bool active = st->cur_cmd != NULL || st->escaped || !st->seen_word;
    boundary(st, false);
    if (kind == 1 && active) st->sub_depth++;
}

static void ev_sub_close(void *ctx, uint8_t kind) {
    EvalState *st = (EvalState *)ctx;
    boundary(st, false);
    if (kind == 1 && st->sub_depth > 0) st->sub_depth--;
}

static void ev_keyword(void *ctx, const char *kw, uint16_t len) {
    EvalState *st = (EvalState *)ctx;
    (void)kw; (void)len;
    boundary(st, false);
    if (cmdi_cfg.feat_flags & CMDI_FEAT_KEYWORDS) st->syntax |= CMDI_SYN_KEYWORD;
}

static void ev_assign(void *ctx, const char *text, uint16_t len, uint16_t flags) {
    EvalState *st = (EvalState *)ctx;
    (void)flags;
    if (cmdi_cfg.feat_flags & CMDI_FEAT_KEYWORDS) st->syntax |= CMDI_SYN_ASSIGN;

    var_store(st, text, len);

}

static void ev_word(void *ctx, const char *w, uint16_t len, uint16_t flags, uint8_t pos,
                    const char *raw, uint16_t rawlen) {
    EvalState *st = (EvalState *)ctx;
    st->seen_word = true;
    if (flags & CMP_WF_IFS) { st->global_obf |= OBF_IFS_ABUSE; return; }
    uint8_t wobf = word_obf(flags);
    if ((flags & CMP_WF_GLOB) && len > 0 && w[0] == '/') wobf |= OBF_GLOB_PATH;
    bool isvar = (flags & CMP_WF_VAR) != 0;

    if (pos == CMP_POS_CMD) eval_cmd_word(st, w, len, flags, wobf, isvar, raw, rawlen);
    else                     eval_arg_word(st, w, len, flags, wobf, isvar, raw, rawlen);
}

static void ev_heredoc(void *ctx, const char *text, size_t len) {
    EvalState *st = (EvalState *)ctx;

    if (!st->cur_cmd || st->cur_cat != CAT_EXEC_INTERP || len == 0) return;
    if (st->depth >= CMDI_MAX_NEST_DEPTH) return;
    if (len > 8192) len = 8192;
    cmdi_result_t sub;
    eval_stream(text, len, &sub, st->depth + 1, true, st->decode_depth);
    if (sub.score >= 60)
        merge_sub_result(st, &sub, text, (uint16_t)len, "HEREDOC_SCRIPT");
}

static void ev_redirect(void *ctx, const char *w, uint16_t len, uint16_t flags, uint8_t op) {
    EvalState *st = (EvalState *)ctx;
    if (flags & CMP_WF_IFS) { st->global_obf |= OBF_IFS_ABUSE; return; }
    uint8_t wobf = word_obf(flags);
    if (wobf) st->global_obf |= wobf;

    if (op == CMP_RD_HERE_STR && st->cur_cmd && st->cur_cat == CAT_EXEC_INTERP) {
        if (st->depth < CMDI_MAX_NEST_DEPTH) {
            cmdi_result_t sub;
            eval_stream(w, len, &sub, st->depth + 1, true, st->decode_depth);
            if (sub.score >= 60) merge_sub_result(st, &sub, w, len, "HERESTRING_SCRIPT");
        }
        return;
    }
    bool isvar = (flags & CMP_WF_VAR) != 0;
    uint8_t at = classify_arg(w, len, isvar);
    uint8_t floor_t = redir_tier_floor(at);
    if (st->cur_cmd) {
        st->arg_facts |= fact_of_arg(w, len, at);
        uint8_t tier = tier_of(st->cur_cmd, at);
        if (floor_t > tier) tier = floor_t;
        if (tier > st->max_tier) st->max_tier = tier;
    } else {
        if (st->pending_arg_cnt < 4) st->pending_arg_types[st->pending_arg_cnt++] = at;
        if (floor_t > st->pending_tier_floor) st->pending_tier_floor = floor_t;
    }
}

static void ev_overflow(void *ctx, uint8_t why) {
    EvalState *st = (EvalState *)ctx;
    (void)why;
    st->depth_overflow = true;
}

static void score_to_level(cmdi_result_t *o) {
    if (o->score >= SCORE_CRIT)        o->level = CMDI_LVL_CRITICAL;
    else if (o->score >= SCORE_HIGH)   o->level = o->obfusc ? CMDI_LVL_CRITICAL : CMDI_LVL_HIGH;
    else if (o->score >= SCORE_MEDIUM) o->level = CMDI_LVL_MEDIUM;
    else if (o->score > 0)             o->level = CMDI_LVL_LOW;
    else { o->level = CMDI_LVL_NONE; o->reason = NULL; }
}

static bool sole_token_input(const char *s, size_t len) {
    size_t a = 0, b = len;
    while (a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\n' || s[a] == '\r')) a++;
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\n' || s[b - 1] == '\r')) b--;
    if (a >= b) return false;
    for (size_t i = a; i < b; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c <= 0x20 || c == 0x7F) return false;
        if (strchr(";|&$`()<>\"'\\*?[]{}~#=/:", (int)c) != NULL) return false;
    }
    return true;
}

static void eval_stream(const char *s, size_t len,
                        cmdi_result_t *out, int depth, bool force_escaped, int decode_depth) {
    memset(out, 0, sizeof *out);
    if (!s || len == 0) return;

    EvalState st;
    memset(&st, 0, sizeof st);
    st.out = out;
    st.depth = depth;
    st.decode_depth = decode_depth;
    st.has_escapement = scan_has_escapement(s, len);
    st.escaped = force_escaped;
    st.prev_cat = CAT_NONE;
    st.sole_input = sole_token_input(s, len);

    static const CmdiParserOps OPS = {
        ev_list_sep, ev_pipe, ev_sub_open, ev_sub_close,
        ev_word, ev_redirect, ev_keyword, ev_assign, ev_heredoc, ev_overflow
    };
    (void)cmdi_parse(s, len, &OPS, &st, depth);
    if (!st.depth_overflow) flush_unit(&st);

    if (st.depth_overflow) {
        out->score = SCORE_CRIT;
        out->reason = "SUBSHELL_DEPTH_OVERFLOW";
        out->obfusc |= OBF_DEPTH_DOS;
    }
    out->obfusc |= st.global_obf;
    out->syntax |= st.syntax;
    if (out->score > 0 && out->reason == NULL) out->reason = "CMD_ARG_MATRIX_MATCH";
    score_to_level(out);
}

static bool quote_breakout_meta(const char *s, size_t len, size_t j) {
    if (j >= len) return false;
    char c = s[j];
    if (c == ';' || c == '|' || c == '&' || c == '`') return true;
    return c == '$' && j + 1 < len && s[j + 1] == '(';
}

static void quote_breakout_merge(cmdi_result_t *out, const cmdi_result_t *sub) {
    if (sub->score < 60 || sub->score <= out->score) return;
    uint8_t obf = out->obfusc;
    uint16_t syn = out->syntax;
    *out = *sub;
    out->obfusc |= obf;
    out->syntax |= syn;
    out->reason = "QUOTE_BREAKOUT_CONTEXT";
    score_to_level(out);
}

static void eval_quote_breakout(const char *s, size_t len, cmdi_result_t *out) {
    size_t i = 0;
    int tried = 0;

    while (i < len && tried < 8) {
        const char *p1 = (const char *)memchr(s + i, '\'', len - i);
        const char *p2 = (const char *)memchr(s + i, '"', len - i);
        if (!p1 && !p2) break;
        const char *q = (!p2 || (p1 && p1 < p2)) ? p1 : p2;
        i = (size_t)(q - s);
        size_t j = i + 1;
        while (j < len && (s[j] == ' ' || s[j] == '\t')) j++;
        if (quote_breakout_meta(s, len, j)) {
            tried++;
            cmdi_result_t sub;
            eval_stream(s + j, len - j, &sub, 1, true, 0);
            quote_breakout_merge(out, &sub);
        }
        i++;
    }
}

void cmdi_eval(const char *input, size_t len, cmdi_result_t *out) {
    if (!out) return;
    if (!input || len == 0) { memset(out, 0, sizeof *out); return; }
    eval_stream(input, len, out, 0, false, 0);
    if (out->score < SCORE_HIGH && scan_has_escapement(input, len))
        eval_quote_breakout(input, len, out);
    atomic_fetch_add_explicit(&g_evals, 1, memory_order_relaxed);
    unsigned lvl = (unsigned)out->level;
    if (lvl <= 4) atomic_fetch_add_explicit(&g_levels[lvl], 1, memory_order_relaxed);
    if (out->obfusc) atomic_fetch_add_explicit(&g_obfuscated, 1, memory_order_relaxed);
}

int cmdi_check(const char *input, size_t len) {
    cmdi_result_t r;
    cmdi_eval(input, len, &r);
    return (int)r.level;
}

void cmdi_stats(cmdi_stats_t *out) {
    if (!out) return;
    out->evals = atomic_load_explicit(&g_evals, memory_order_relaxed);
    for (unsigned i = 0; i < 5; i++)
        out->levels[i] = atomic_load_explicit(&g_levels[i], memory_order_relaxed);
    out->obfuscated = atomic_load_explicit(&g_obfuscated, memory_order_relaxed);
}

void cmdi_stats_reset(void) {
    atomic_store_explicit(&g_evals, 0, memory_order_relaxed);
    for (unsigned i = 0; i < 5; i++) atomic_store_explicit(&g_levels[i], 0, memory_order_relaxed);
    atomic_store_explicit(&g_obfuscated, 0, memory_order_relaxed);
}

const char *cmdi_level_name(cmdi_level_t level) {
    static const char *const N[] = {"NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"};
    return ((unsigned)level <= 4u) ? N[level] : "?";
}
