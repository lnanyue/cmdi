#ifndef CMDI_INTERNAL_H
#define CMDI_INTERNAL_H

#include "cmdi.h"
#include "cmdi_util.h"

#define CMDI_NUM_CATEGORIES 16
#define CMDI_STANDALONE_DIV  4
#define CMDI_MAX_NEST_DEPTH  4
#define CMDI_WBUF            512

enum {
    CAT_NONE        = 0,
    CAT_PASSTHROUGH = 1,
    CAT_QUERY       = 2,
    CAT_FILE_READ   = 3,
    CAT_NET_OUT     = 4,
    CAT_EXEC_INTERP = 5,
    CAT_DECODE      = 6,
    CAT_WRITE_PRIV  = 7,
    CAT_EXEC_DIRECT = 8,
    CAT_ARCHIVE     = 9,
    CAT_DESTROY     = 10,
    CAT_ENV         = 11
};

enum {
    ARG_PLAIN    = 1,
    ARG_PATH_SYS = 2,
    ARG_OPT_EXEC = 3,
    ARG_URL_IP   = 4,
    ARG_VAR_EXP  = 5,
    ARG_GLOB     = 6,
    ARG_PATH_TMP = 7
};

#define OBF_QUOTE_SPLIT  (1u << 0)
#define OBF_ESCAPE       (1u << 1)
#define OBF_LINE_CONT    (1u << 2)
#define OBF_ANSI_C       (1u << 3)
#define OBF_IFS_ABUSE    (1u << 4)
#define OBF_GLOB_PATH    (1u << 5)
#define OBF_DEPTH_DOS    (1u << 6)
#define OBF_BRACE_EXPAND (1u << 7)

#define CMDI_FEAT_WIN_VAR      (1u << 0)
#define CMDI_FEAT_ANSI_DECODE  (1u << 1)
#define CMDI_FEAT_BASE64_ENC   (1u << 2)
#define CMDI_FEAT_VAR_SPLICE   (1u << 3)
#define CMDI_FEAT_VAR_CMD      (1u << 4)
#define CMDI_FEAT_KEYWORDS     (1u << 5)
#define CMDI_FEAT_ALL          (0x3Fu)

typedef struct {
    const char *name;
    uint8_t     name_len;
    uint8_t     base;
    uint8_t     category;
    uint8_t     weight[8];
} CmdiRule;

typedef struct {
    uint32_t feat_flags;
    uint8_t  weight_lut[4];
    uint8_t  adj_matrix[CMDI_NUM_CATEGORIES][CMDI_NUM_CATEGORIES];
    uint8_t  obf_unknown_cmd;
    uint8_t  redirect_base;
    uint8_t  encoded_score;
    uint8_t  decode_max_depth;
} CmdiConfig;

extern const CmdiRule cmdi_rules_table[];
extern const uint32_t cmdi_rules_count;
extern const CmdiConfig cmdi_cfg;

extern const char *const cmdi_disabled_rules[];
extern const uint32_t cmdi_disabled_count;

const CmdiRule *cmdi_rule_lookup(const char *name, size_t len);

#endif
