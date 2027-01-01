/*
 * cmdi_classify.c — 词级语义分类与判据（无状态纯函数，供求值引擎调用）
 *
 * 覆盖：命令名归一化（小写/basename/Windows 后缀）、参数类型分类（系统路径/URL/执行开关/
 * 临时目录/变量/glob；/etc 与 /proc 只读元数据豁免、裸主机名识别）、未知命令证据判据、
 * 代码执行原语识别、局部误报抑制判定。
 */
#include <ctype.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "cmdi_eval.h"

/* 命令名是否带路径形态（用于取 basename） */
static bool is_pathlike_name(const char *tmp, size_t n) {
    if (tmp[0] == '/' || tmp[0] == '~') return true;
    if (n >= 2 && tmp[0] == '.' &&
        (tmp[1] == '/' || (tmp[1] == '.' && n >= 3 && tmp[2] == '/'))) return true;
    if (memchr(tmp, '\\', n) != NULL) return true;
    return n >= 3 && isalpha((unsigned char)tmp[0]) && tmp[1] == ':' &&
           (tmp[2] == '\\' || tmp[2] == '/');
}

/* 最后一个路径分隔符之后的位置（basename 起点） */
static size_t name_basename(const char *tmp, size_t n) {
    for (size_t k = n; k > 0; k--)
        if (tmp[k - 1] == '/' || tmp[k - 1] == '\\') return k;
    return 0;
}

/* 剥离 Windows 可执行后缀（仅小写归一化后匹配） */
static size_t strip_win_suffix(const char *tmp, size_t st, size_t l) {
    static const char *const SUF[] = {".exe", ".com", ".bat", ".cmd"};
    for (size_t s = 0; s < sizeof(SUF) / sizeof(SUF[0]); s++) {
        size_t sl = strlen(SUF[s]);
        if (l > sl && memcmp(tmp + st + l - sl, SUF[s], sl) == 0) return l - sl;
    }
    return l;
}

/* 命令名归一化：ASCII 小写 + 仅路径形态取 basename + Windows 后缀剥离 */
bool normalize_cmd(const char *w, uint16_t len, char *out, size_t cap, size_t *out_len) {
    char tmp[96];
    size_t n = 0;
    for (uint16_t i = 0; i < len && n < sizeof(tmp) - 1; i++) tmp[n++] = cmdi_ascii_lower(w[i]);
    if (n == 0) return false;

    size_t st = is_pathlike_name(tmp, n) ? name_basename(tmp, n) : 0;
    size_t l = strip_win_suffix(tmp, st, n - st);
    if (l == 0 || l >= cap) return false;
    memcpy(out, tmp + st, l);
    out[l] = '\0';
    *out_len = l;
    return true;
}

static bool ci_contains(const char *w, uint16_t len, const char *needle) {
    return cmdi_ci_find(w, len, needle, strlen(needle)) != (size_t)-1;
}

/* 路径中含 ".." 段（防白名单/前缀匹配被路径穿越绕过） */
static bool has_dotdot(const char *w, uint16_t len) {
    for (uint16_t i = 0; i + 1 < len; i++)
        if (w[i] == '.' && w[i + 1] == '.') return true;
    return false;
}

/* 临时可写目录本身（精确 /tmp、/var/tmp、/dev/shm，允许前导重复斜杠与尾部斜杠） */
static bool tmp_root_dir(const char *w, uint16_t len) {
    if (w[0] != '/') return false;
    uint16_t k = 0;
    while (k + 1 < len && w[k] == '/' && w[k + 1] == '/') k++;
    const char *p = w + k;
    uint16_t pl = (uint16_t)(len - k);
    while (pl > 1 && p[pl - 1] == '/') pl--;
    return (pl == 4 && memcmp(p, "/tmp", 4) == 0) ||
           (pl == 8 && (memcmp(p, "/var/tmp", 8) == 0 || memcmp(p, "/dev/shm", 8) == 0));
}

/* 含 ".." 的路径：最后一个 ".." 之后直接进入敏感目录（/tmp/../etc/passwd）则按系统路径处理 */
static bool dotdot_into_sensitive(const char *w, uint16_t len) {
    const char *after = NULL;
    for (uint16_t i = 0; i + 1 < len; i++)
        if (w[i] == '.' && w[i + 1] == '.') after = w + i + 2;
    if (!after) return false;
    size_t rem = (size_t)(w + len - after);
    static const char *const PRE[] = {
        "/etc/", "/proc/", "/bin/", "/sbin/", "/root/", "/boot/", "/dev/",
        "/var/spool/", "/usr/bin/", "/usr/sbin/"
    };
    for (size_t k = 0; k < sizeof PRE / sizeof PRE[0]; k++) {
        size_t l = strlen(PRE[k]);
        if (rem >= l && cmdi_ci_eq(after, PRE[k], l)) return true;
    }
    return false;
}

static bool is_ipv4(const char *w, uint16_t len) {
    int parts = 0, digits = 0, val = 0;
    for (uint16_t i = 0; i < len; i++) {
        char c = w[i];
        if (c >= '0' && c <= '9') {
            if (++digits > 3) return false;
            val = val * 10 + (c - '0');
            if (val > 255) return false;
        } else if (c == '.') {
            if (digits == 0) return false;
            parts++; digits = 0; val = 0;
        } else return false;
    }
    return parts == 3 && digits > 0;
}

/* /etc 下非凭据、非持久化的系统元数据（主机名/解析/发行版信息）：不计入敏感路径提档。
 * 仅精确豁免文件本身（允许一个尾斜杠）；含 ".." 或子路径不豁免（/etc/hosts/../shadow）。 */
static bool benign_etc_path(const char *w, uint16_t len) {
    static const struct { const char *s; size_t n; } OK[] = {
        {"/etc/hosts", sizeof("/etc/hosts") - 1},
        {"/etc/hostname", sizeof("/etc/hostname") - 1},
        {"/etc/resolv.conf", sizeof("/etc/resolv.conf") - 1},
        {"/etc/os-release", sizeof("/etc/os-release") - 1},
        {"/etc/issue", sizeof("/etc/issue") - 1},
        {"/etc/timezone", sizeof("/etc/timezone") - 1},
        {"/etc/localtime", sizeof("/etc/localtime") - 1},
        {"/etc/machine-id", sizeof("/etc/machine-id") - 1}
    };
    if (has_dotdot(w, len)) return false;
    for (size_t i = 0; i < sizeof(OK) / sizeof(OK[0]); i++) {
        size_t l = OK[i].n;
        if ((len == l || (len == l + 1 && w[l] == '/')) && memcmp(w, OK[i].s, l) == 0) return true;
    }
    return false;
}

/* 只读系统概览伪文件：读取不泄露凭据/环境，也不构成写入链；与 benign_etc_path 同级 */
static bool benign_proc_path(const char *w, uint16_t len) {
    static const struct { const char *s; size_t n; } OK[] = {
        {"/proc/meminfo", sizeof("/proc/meminfo") - 1},
        {"/proc/cpuinfo", sizeof("/proc/cpuinfo") - 1},
        {"/proc/version", sizeof("/proc/version") - 1},
        {"/proc/uptime", sizeof("/proc/uptime") - 1},
        {"/proc/loadavg", sizeof("/proc/loadavg") - 1},
        {"/proc/stat", sizeof("/proc/stat") - 1},
        {"/proc/mounts", sizeof("/proc/mounts") - 1},
        {"/proc/filesystems", sizeof("/proc/filesystems") - 1}
    };
    for (size_t i = 0; i < sizeof(OK) / sizeof(OK[0]); i++)
        if (len == OK[i].n && memcmp(w, OK[i].s, OK[i].n) == 0) return true;
    return false;
}

static bool host_label_ok(const char *w, uint16_t start, uint16_t end) {
    uint16_t ll = (uint16_t)(end - start);
    if (ll == 0 || ll > 63) return false;
    return w[start] != '-' && w[end - 1] != '-';
}

static bool host_tld_ok(const char *w, uint16_t len, uint16_t lastlen) {
    if (lastlen < 2 || lastlen > 63) return false;
    uint16_t alpha = 0;
    for (uint16_t i = (uint16_t)(len - lastlen); i < len; i++) {
        char c = w[i];
        if (isalpha((unsigned char)c)) alpha++;
        else if (c != '-') return false;
    }
    return alpha >= 2;
}

/* 裸主机名/域名（无 scheme）：curl acs.x.com / nslookup x.domain；作为 URL 类实参参与 U 权重 */
static bool is_bare_host(const char *w, uint16_t len) {
    if (len < 4 || len > 253) return false;
    uint16_t start = 0, lastlen = 0;
    int labels = 0;
    for (uint16_t i = 0; i <= len; i++) {
        char c = (i < len) ? w[i] : '.';
        if (c == '.') {
            if (!host_label_ok(w, start, i)) return false;
            if (i == len) lastlen = (uint16_t)(i - start);
            labels++;
            start = (uint16_t)(i + 1);
        } else if (!(isalnum((unsigned char)c) || c == '-')) {
            return false;
        }
    }
    return labels >= 2 && host_tld_ok(w, len, lastlen);
}

static bool is_url_arg(const char *w, uint16_t len) {
    if (len >= 7 && cmdi_ci_eq(w, "http://", 7)) return true;
    if (len >= 8 && cmdi_ci_eq(w, "https://", 8)) return true;
    if (len >= 6 && cmdi_ci_eq(w, "ftp://", 6)) return true;
    if (len >= 7 && w[0] >= '0' && w[0] <= '9' && is_ipv4(w, len)) return true;
    return len >= 4 && memchr(w, '.', len) && is_bare_host(w, len);
}

static bool long_exec_opt(const char *w, uint16_t len) {
    if (len >= 8 && ci_contains(w, len, "--decode")) return true;
    if (len >= 6 && (ci_contains(w, len, "--exec") || ci_contains(w, len, "--eval"))) return true;
    if (len >= 7 && ci_contains(w, len, "--command")) return true;
    return ci_contains(w, len, "--no-preserve-root");
}

/* 执行开关参数（-c/-e/-d/-i/-r/--exec/--eval/--command/--decode//c//k） */
static bool is_exec_option(const char *w, uint16_t len) {
    if (len < 2) return false;
    if (w[0] == '-') {
        char c1 = cmdi_ascii_lower(w[1]);
        if (c1 != '\0' && memchr("cedir", c1, 5) != NULL) return true;
        return long_exec_opt(w, len);
    }
    return len == 2 && w[0] == '/' && memchr("ckCK", w[1], 4) != NULL;
}

/* 临时可写路径及其子路径（复用 tmp_root_dir 判断目录本身） */
static bool path_is_tmp(const char *p, uint16_t pl) {
    if (tmp_root_dir(p, pl)) return true;
    return (pl >= 5 && memcmp(p, "/tmp/", 5) == 0) ||
           (pl >= 9 && memcmp(p, "/var/tmp/", 9) == 0) ||
           (pl >= 9 && memcmp(p, "/dev/shm/", 9) == 0);
}

static const struct { const char *s; uint8_t n; } SYS_PRE[] = {
    {"/bin/", 5}, {"/sbin/", 6}, {"/root/", 6}, {"/boot/", 6},
    {"/var/spool/", 11}, {"/usr/bin/", 9}, {"/usr/sbin/", 10},
    {"/dev/tcp/", 9}, {"/dev/sd", 7}, {"/dev/hd", 7},
    {"/dev/nvme", 9}, {"/dev/disk", 10}
};

static bool path_has_prefix(const char *p, uint16_t pl, const char *s, uint8_t n) {
    return pl >= n && memcmp(p, s, n) == 0;
}

static bool path_has_sys_prefix(const char *p, uint16_t pl) {
    for (size_t i = 0; i < sizeof SYS_PRE / sizeof SYS_PRE[0]; i++)
        if (path_has_prefix(p, pl, SYS_PRE[i].s, SYS_PRE[i].n)) return true;
    return false;
}

/* Unix 绝对路径分类（含前导多余斜杠折叠与 .. 穿越兜底） */
static uint8_t classify_unix_path(const char *w, uint16_t len) {
    /* 折叠前导多余斜杠：//etc/passwd、///bin/sh 与单斜杠等价 */
    uint16_t k = 0;
    while (k + 1 < len && w[k] == '/' && w[k + 1] == '/') k++;
    const char *p = w + k;
    uint16_t pl = (uint16_t)(len - k);
    /* 路径穿越兜底：/tmp/../etc/passwd、/bin/../etc/passwd */
    if (dotdot_into_sensitive(p, pl)) return ARG_PATH_SYS;
    if (path_is_tmp(p, pl)) return ARG_PATH_TMP;
    if (path_has_prefix(p, pl, "/etc/", 5)) return benign_etc_path(p, pl) ? ARG_PLAIN : ARG_PATH_SYS;
    if (path_has_prefix(p, pl, "/proc/", 6)) return benign_proc_path(p, pl) ? ARG_PLAIN : ARG_PATH_SYS;
    if (pl == 4 && memcmp(p, "/etc", 4) == 0) return ARG_PATH_SYS;
    if (path_has_sys_prefix(p, pl)) return ARG_PATH_SYS;
    if (memchr(p, '?', pl) || memchr(p, '*', pl) || memchr(p, '[', pl)) return ARG_GLOB;
    return ARG_PLAIN;
}

static bool win_sensitive_path(const char *w, uint16_t len) {
    static const char *const SENS[] = {
        "\\windows", "\\system32", "\\sam", "\\config\\", "\\users\\", "\\boot.ini"
    };
    for (size_t i = 0; i < sizeof SENS / sizeof SENS[0]; i++)
        if (ci_contains(w, len, SENS[i])) return true;
    return false;
}

static bool is_win_path(const char *w, uint16_t len) {
    if (len >= 3 && isalpha((unsigned char)w[0]) && w[1] == ':' &&
        (w[2] == '\\' || w[2] == '/')) return true;
    return memchr(w, '\\', len) != NULL;
}

static bool win_meta_path(const char *w, uint16_t len) {
    return ci_contains(w, len, "windows") &&
           (ci_contains(w, len, "system32") || ci_contains(w, len, "win.ini") ||
            ci_contains(w, len, "drivers") || ci_contains(w, len, "system"));
}

uint8_t classify_arg(const char *w, uint16_t len, uint8_t is_var) {
    if (is_var) return ARG_VAR_EXP;
    if (len == 0) return ARG_PLAIN;

    if (is_url_arg(w, len)) return ARG_URL_IP;
    if (is_exec_option(w, len)) return ARG_OPT_EXEC;
    if (w[0] == '/') return classify_unix_path(w, len);
    if (len >= 5 && memcmp(w, ".ssh/", 5) == 0) return ARG_PATH_SYS;
    if (is_win_path(w, len)) return win_sensitive_path(w, len) ? ARG_PATH_SYS : ARG_PLAIN;
    if (win_meta_path(w, len)) return ARG_PATH_SYS;
    if (len >= 3 && w[0] == '%' && memchr(w + 1, '%', (size_t)len - 1) != NULL) return ARG_VAR_EXP;

    return ARG_PLAIN;
}

/* 未知命令名是否需要“像命令名”才参与证据结算：仅字母数字/-/_（可带路径前缀、允许 ./ 开头）；
 * 以 '/' 开头的通配命令名（/bin/c?t、/usr/bin/wh*ami）同样放行，交给未知命令实参证据结算。
 * 排除 YAML/JSON 键（host:、{event:）、代码成员路径（response.body_string.contains）、
 * 标记符号（![]）、带点扩展名混淆等非命令 token，避免把配置/正文当命令。 */
/* 未知命令名允许字符：字母数字 / _ - 路径斜杠；绝对路径形态额外允许通配 */
static bool name_char_ok(unsigned char c, bool path) {
    if (isalpha(c)) return true;
    if (isdigit(c) || c == '_' || c == '-' || c == '/') return true;
    return path && (c == '?' || c == '*' || c == '[' || c == ']');
}

bool unknown_name_ok(const char *w, uint16_t len) {
    if (len < 2 || len > 32) return false;
    uint16_t i = 0;
    if (w[0] == '.' && len >= 3 && w[1] == '/') i = 2;
    bool alpha = false;
    bool path = w[0] == '/';
    for (; i < len; i++) {
        unsigned char c = (unsigned char)w[i];
        if (!name_char_ok(c, path)) return false;
        if (isalpha(c)) alpha = true;
    }
    return alpha;
}

static const struct { const char *s; uint8_t n; } URL_EXEC_EXT[] = {
    {".sh", 3}, {".bash", 5}, {".zsh", 4}, {".exe", 4}, {".ps1", 4}, {".bat", 4},
    {".cmd", 4}, {".vbs", 4}, {".vbe", 4}, {".hta", 4}, {".scr", 4}, {".jar", 4},
    {".py", 3}, {".pl", 3}, {".elf", 4}, {".bin", 4}
};

/* URL 查询/片段/空白/引号边界 */
static bool url_part_end(char c) {
    return c == '?' || c == '#' || c == ' ' || c == '\'';
}

static bool url_ext_match(const char *w, uint16_t len, uint16_t i) {
    for (size_t e = 0; e < sizeof(URL_EXEC_EXT) / sizeof(URL_EXEC_EXT[0]); e++) {
        size_t el = URL_EXEC_EXT[e].n;
        if (i + el > len || !cmdi_ci_eq(w + i, URL_EXEC_EXT[e].s, el)) continue;
        if (i + el == len) return true;
        char nx = w[i + el];
        if (url_part_end(nx) || nx == '/') return true;
    }
    return false;
}

/* URL 以可执行/脚本扩展名结尾（下载即执行链的高危形态）：curl http://x/shell.sh */
bool url_has_exec_ext(const char *w, uint16_t len) {
    uint16_t host = 0, slash = 0;
    if (len >= 7 && cmdi_ci_eq(w, "http://", 7)) host = 7;
    else if (len >= 8 && cmdi_ci_eq(w, "https://", 8)) host = 8;
    else return false;
    for (uint16_t i = host; i < len; i++) {
        char c = w[i];
        if (url_part_end(c)) break;
        if (c == '/') slash = i;
    }
    if (slash == 0) return false;
    for (uint16_t i = slash; i < len; i++) {
        char c = w[i];
        if (url_part_end(c)) break;
        if (c == '.' && url_ext_match(w, len, i)) return true;
    }
    return false;
}

/* 未知命令的实参证据：要求实参本身是“干净的敏感目标”——
 *   系统路径：以 '/' 或盘符开头的独立路径（排除 ExePath=\Windows 这类赋值片段）；
 *   临时可写路径：/tmp/、/var/tmp/、/dev/shm/ 下的独立路径；
 *   网络：仅 http(s) 可执行/脚本扩展名 URL（普通 URL 太常见，不单独作为未知命令证据）。 */
uint8_t unknown_arg_tier(const char *w, uint16_t len, uint8_t atype) {
    if (memchr(w, '=', len)) return 0;
    if (atype == ARG_PATH_SYS) {
        if (len < 3) return 0;
        if (w[0] == '/') return 3;
        if (isalpha((unsigned char)w[0]) && w[1] == ':' && (w[2] == '\\' || w[2] == '/')) return 3;
        return 0;
    }
    if (atype == ARG_PATH_TMP) return len >= 6 ? 2 : 0;
    if (atype == ARG_URL_IP && url_has_exec_ext(w, len)) return 2;
    return 0;
}

/* 参数档位下限：URL 带可执行扩展名至少 tier=3（高于多数规则的 URL tier=2） */
uint8_t arg_tier_floor(const char *w, uint16_t len, uint8_t atype) {
    if (atype == ARG_URL_IP && url_has_exec_ext(w, len)) return 3;
    /* 临时可写目录：目录本身（/tmp、/var/tmp、/dev/shm）给 1 档，避免 ls /tmp 类误报；
     * 目录下的具体落地路径给 2 档（中危落地路径，不给满档避免 benign 误报） */
    if (atype == ARG_PATH_TMP) return tmp_root_dir(w, len) ? 1 : 2;
    return 0;
}

static bool looks_like_jwt(const char *w, uint16_t len) {
    if (len < 32 || memcmp(w, "eyJ", 3) != 0) return false;
    int dots = 0;
    for (uint16_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)w[i];
        if (c == '.') { dots++; continue; }
        if (!(isalnum(c) || c == '_' || c == '-')) return false;
    }
    return dots >= 2;
}

bool is_locally_suppressed(const char *w, uint16_t len, const EvalState *st, uint8_t wobf) {
    if (st->has_escapement || st->global_obf != 0 || wobf != 0 || len < 16) return false;
    if (looks_like_jwt(w, len)) return true;
    size_t ctrl = 0; /* 仅 ASCII 控制字符计为二进制；UTF-8 高位字节是正常文本 */
    for (uint16_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)w[i];
        if ((c < 0x20 && c != '\t' && c != '\n' && c != '\r') || c == 0x7f) ctrl++;
    }
    return ctrl * 4 >= len;
}

bool is_script_opt(const char *w, uint16_t len) {
    static const struct { const char *s; uint8_t n; } OPTS[] = {
        {"-c", 2}, {"/c", 2}, {"/k", 2}, {"-e", 2}, {"-r", 2},
        {"--command", 9}, {"-command", 8}, {"-cmd", 4}, {"-eval", 5}, {"--eval", 6}
    };
    if (len < 2 || len > 10) return false;
    for (size_t i = 0; i < sizeof(OPTS) / sizeof(OPTS[0]); i++)
        if (len == OPTS[i].n && cmdi_ci_eq(w, OPTS[i].s, len)) return true;
    return false;
}

bool is_powershell_encoded_opt(const char *w, uint16_t len) {
    return len >= 4 && ci_contains(w, len, "-enc");
}

/* 解释器内联脚本是否在做“读 stdin + base64 解码”（python -c / perl -ne / node -e / ruby -e / php -r） */
bool inline_b64_hint(const char *w, uint16_t len) {
    static const char *const DEC[] = {
        "b64decode", "decodebytes", "decode_base64", "decode64",
        "base64_decode", "frombase64string", "atob(", "'base64'", "\"base64\""
    };
    static const char *const IN[] = {
        "stdin", "readfilesync(0", "file_get_contents", "gets", "$_",
        "read(", "input(", "open(0", "readline"
    };
    bool dec = false;
    for (size_t k = 0; k < sizeof DEC / sizeof DEC[0]; k++) {
        if (cmdi_ci_find(w, len, DEC[k], strlen(DEC[k])) != (size_t)-1) { dec = true; break; }
    }
    if (!dec) return false;
    for (size_t k = 0; k < sizeof IN / sizeof IN[0]; k++) {
        if (cmdi_ci_find(w, len, IN[k], strlen(IN[k])) != (size_t)-1) return true;
    }
    return false;
}

/* 代码执行原语名称表（单一来源；bare=裸函数名也识别，system/popen 过于常见仅识别点分形式） */
const CmdiExecSinkName CMDI_EXEC_SINKS[CMDI_EXEC_SINK_COUNT] = {
    {"system", false},
    {"popen", false},
    {"shell_exec", true},
    {"passthru", true},
    {"proc_open", true}
};

/* 代码级命令执行原语的方法式调用（io.popen(args.cmd,'r')、os.system(...)、
 * child_process.exec(...)）：出现在任意词位都代表明确的执行意图，不依赖 shell 分隔符。 */
bool is_code_exec_sink(const char *w, uint16_t len) {
    if (len < 8 || len > 48) return false;
    if (memchr(w, '.', len) || memchr(w, ':', len)) {
        /* 点分/命名空间式：io.popen / os.system / child_process.exec / runtime.exec */
        static const char *const DOTTED[] = {
            "io.popen", "os.popen", "os.system", "os.execute",
            "child_process.exec", "child_process.execsync", "runtime.exec"
        };
        for (size_t s = 0; s < sizeof DOTTED / sizeof DOTTED[0]; s++)
            if (cmdi_ci_suffix(w, len, DOTTED[s], true)) return true;
        return false;
    }
    /* 裸函数名（PHP/自定义包装器）：名称表中 bare=true 的项（shell_exec / passthru / proc_open） */
    for (size_t s = 0; s < CMDI_EXEC_SINK_COUNT; s++)
        if (CMDI_EXEC_SINKS[s].bare && cmdi_ci_suffix(w, len, CMDI_EXEC_SINKS[s].name, true)) return true;
    return false;
}
