#ifndef CMDI_EVAL_H
#define CMDI_EVAL_H

#include <ctype.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "cmdi_internal.h"
#include "cmdi_parser.h"

#define FACT_URL          (1u << 0)
#define FACT_URL_EXEC     (1u << 1)
#define FACT_PATH_SYS     (1u << 2)
#define FACT_PATH_TMP     (1u << 3)
#define FACT_SCRIPT_OPT   (1u << 4)
#define FACT_VAR          (1u << 5)
#define FACT_GLOB         (1u << 6)

#define CAP_NET_DL        (1u << 0)
#define CAP_FILE_WRITE    (1u << 1)
#define CAP_EXEC_SINK     (1u << 2)
#define CAP_DESTROY       (1u << 3)
#define CAP_DECODE        (1u << 4)

#define CMDI_VAR_SLOTS    8
#define CMDI_VAR_NAME_MAX 16
#define CMDI_VAR_VAL_MAX  48

#define DEC_CMD_NONE    0
#define DEC_CMD_BASE64  1
#define DEC_CMD_XXD     2
#define DEC_CMD_OPENSSL 3
#define DEC_CMD_INTERP  4
#define PIPE_DEC_NONE   0
#define PIPE_DEC_B64    1
#define PIPE_DEC_HEX    2

#define CMDI_PFMT_MAX   96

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

typedef struct {
    cmdi_result_t        *out;

    bool     has_escapement;
    uint8_t  global_obf;
    bool     depth_overflow;
    bool     sole_input;
    int      depth;
    int      decode_depth;

    bool     escaped;
    bool     glob_cmd;

    uint8_t  prev_cat;
    const CmdiRule *cur_cmd;
    uint8_t  cur_cat;
    uint16_t cur_base;
    uint8_t  max_tier;
    bool     var_cmd;
    bool     cur_unknown;
    bool     unk_name_ok;
    uint8_t  unk_tier;
    bool     unk_script_next;
    char     unk_name[32];
    uint8_t  unk_name_len;

    uint8_t  pending_arg_types[4];
    uint8_t  pending_arg_cnt;
    uint8_t  pending_tier_floor;
    bool     pending_script;
    bool     pending_decode;

    uint16_t syntax;
    uint8_t  sub_depth;
    bool     seen_word;

    uint8_t  cmd_caps;
    uint16_t arg_facts;
    bool     cur_producer;
    bool     cur_printf;
    bool     cur_has_script;
    uint8_t  dec_cmd;
    uint8_t  pipe_dec;
    uint8_t  openssl_flags;
    bool     dec_file_in;
    bool     dec_expect_val;
    bool     pfmt_set;
    bool     pfmt_on;
    uint8_t  pfmt_len;
    uint8_t  pfmt_pos;
    char     pfmt[CMDI_PFMT_MAX];
    uint16_t pipe_in_len;
    uint16_t pipe_out_len;
    char     pipe_lit[CMDI_WBUF];
    uint8_t  var_cnt;
    uint8_t  var_next;
    struct {
        char    name[CMDI_VAR_NAME_MAX];
        char    val[CMDI_VAR_VAL_MAX];
        uint8_t nlen;
        uint8_t vlen;
    } vars[CMDI_VAR_SLOTS];
} EvalState;

static inline uint8_t tier_of(const CmdiRule *slot, uint8_t atype) {
    return slot->weight[atype];
}

static inline uint8_t redir_tier_floor(uint8_t atype) {
    switch (atype) {
        case ARG_PATH_SYS: return 3;
        case ARG_URL_IP: case ARG_VAR_EXP: return 2;
        case ARG_GLOB: return 1;
        default: return 0;
    }
}

static inline uint8_t word_obf(uint16_t flags) {
    uint8_t o = 0;
    if (flags & CMP_WF_QSPLIT)    o |= OBF_QUOTE_SPLIT;
    if (flags & CMP_WF_LINE_CONT) o |= OBF_LINE_CONT;
    if (flags & CMP_WF_ESCAPE)    o |= OBF_ESCAPE;
    if (flags & CMP_WF_ANSI_C)    o |= OBF_ANSI_C;
    return o;
}

#define CMDI_EXEC_SINK_COUNT 5
typedef struct {
    const char *name;
    bool bare;
} CmdiExecSinkName;
extern const CmdiExecSinkName CMDI_EXEC_SINKS[CMDI_EXEC_SINK_COUNT];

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

bool   scan_has_escapement(const char *s, size_t len);
size_t decode_backslash_escapes(const char *w, uint16_t len, char *out, size_t cap);
size_t unescape_simple(const char *w, uint16_t len, char *out, size_t cap);
size_t b64_decode_text(const char *in, uint16_t len, char *out, size_t cap);
size_t hex_decode_text(const char *in, uint16_t len, char *out, size_t cap);

#endif
