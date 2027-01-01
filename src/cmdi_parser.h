#ifndef CMDI_PARSER_H
#define CMDI_PARSER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define CMP_WF_DQUOTE    (1u << 0)
#define CMP_WF_SQUOTE    (1u << 1)
#define CMP_WF_ANSI_C    (1u << 2)
#define CMP_WF_ESCAPE    (1u << 3)
#define CMP_WF_QSPLIT    (1u << 4)
#define CMP_WF_VAR       (1u << 5)
#define CMP_WF_VAR_ONLY  (1u << 6)
#define CMP_WF_IFS       (1u << 7)
#define CMP_WF_LINE_CONT (1u << 8)
#define CMP_WF_GLOB      (1u << 9)
#define CMP_WF_WINVAR    (1u << 10)
#define CMP_WF_DELAYED   (1u << 11)
#define CMP_WF_ASSIGN    (1u << 12)
#define CMP_WF_ARITH     (1u << 13)
#define CMP_WF_QSPLIT2   (1u << 14)
#define CMP_WF_ESC2      (1u << 15)

enum { CMP_POS_CMD = 0, CMP_POS_ARG = 1 };

enum {
    CMP_RD_NONE = 0,
    CMP_RD_OUT,
    CMP_RD_APPEND,
    CMP_RD_IN,
    CMP_RD_HEREDOC,
    CMP_RD_HERE_STR,
    CMP_RD_DUP_OUT,
    CMP_RD_DUP_IN,
    CMP_RD_RW,
    CMP_RD_CLOBBER,
    CMP_RD_AND_OUT,
    CMP_RD_AND_APPEND
};

typedef struct {
    void (*on_list_sep)(void *ctx, uint8_t kind);
    void (*on_pipe)(void *ctx);
    void (*on_sub_open)(void *ctx, uint8_t kind);
    void (*on_sub_close)(void *ctx, uint8_t kind);

    void (*on_word)(void *ctx, const char *text, uint16_t len, uint16_t flags, uint8_t pos,
                    const char *raw, uint16_t rawlen);
    void (*on_redirect)(void *ctx, const char *text, uint16_t len, uint16_t flags, uint8_t op);
    void (*on_keyword)(void *ctx, const char *kw, uint16_t len);
    void (*on_assign)(void *ctx, const char *text, uint16_t len, uint16_t flags);
    void (*on_heredoc)(void *ctx, const char *text, size_t len);
    void (*on_overflow)(void *ctx, uint8_t why);
} CmdiParserOps;

bool cmdi_parse(const char *src, size_t len, const CmdiParserOps *ops, void *ctx, int depth);

#endif
