#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "cmdi.h"

static volatile uint64_t g_sink;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0 || size > 8192) return 0;
    cmdi_result_t r;
    cmdi_eval((const char *)data, size, &r);
    g_sink += r.score + r.syntax + r.obfusc;
    return 0;
}
