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

#define CMDI_VERSION_STRING          "4.1.0"
#define CMDI_API_VERSION             6u

#define CMDI_SYN_KEYWORD      (1u << 0)
#define CMDI_SYN_ASSIGN       (1u << 1)
#define CMDI_SYN_ANSI_DECODE  (1u << 2)
#define CMDI_SYN_VAR_SPLICE   (1u << 3)
#define CMDI_SYN_VAR_CMD      (1u << 4)
#define CMDI_SYN_WIN_VAR      (1u << 5)
#define CMDI_SYN_BASE64       (1u << 6)
#define CMDI_SYN_DECODE_DEPTH (1u << 7)
#define CMDI_SYN_UNKNOWN_CMD  (1u << 8)
#define CMDI_SYN_ESCAPE_DECODE (1u << 9)
#define CMDI_SYN_VAR_EXPAND   (1u << 10)
#define CMDI_SYN_HEX_DECODE   (1u << 11)

typedef enum {
    CMDI_LVL_NONE     = 0,
    CMDI_LVL_LOW      = 1,
    CMDI_LVL_MEDIUM   = 2,
    CMDI_LVL_HIGH     = 3,
    CMDI_LVL_CRITICAL = 4
} cmdi_level_t;

typedef struct {
    cmdi_level_t level;
    uint16_t     score;
    uint8_t      obfusc;
    uint8_t      matched_category;
    const char  *reason;
    char         matched_cmd[32];
    uint16_t     syntax;
} cmdi_result_t;

typedef struct {
    uint32_t rule_count;
    uint32_t table_size;
    uint32_t disabled_count;
} cmdi_minfo_t;

CMDI_API int cmdi_check(const char *input, size_t len);

CMDI_API void cmdi_eval(const char *input, size_t len, cmdi_result_t *out);

typedef struct {
    uint64_t evals;
    uint64_t levels[5];
    uint64_t obfuscated;
} cmdi_stats_t;

CMDI_API void cmdi_stats(cmdi_stats_t *out);
CMDI_API void cmdi_stats_reset(void);

CMDI_API void cmdi_info(cmdi_minfo_t *out);

CMDI_API const char *cmdi_level_name(cmdi_level_t level);
CMDI_API const char *cmdi_version(void);
CMDI_API uint32_t    cmdi_api_version(void);

#ifdef __cplusplus
}
#endif

#endif
