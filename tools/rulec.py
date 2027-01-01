#!/usr/bin/env python3
"""rulec — 规则编译器：rules/rules.yaml -> rules/cmdi_rules.blob（Flat Binary Blob）

用法：
    python3 tools/rulec.py                       # 默认 spec/out
    python3 tools/rulec.py <rules.yaml> <out.blob>
    python3 tools/rulec.py --check               # 校验现有 blob 与 spec 是否一致，并校验 selftest.tsv 格式（CI 用）

规则包布局（与 src/cmdi_internal.h 的 CmdiHeader / CmdiSlot 严格对应，小端）：
    [0..308)   CmdiHeader  <12I 4B 256B>
    [312..)    CmdiSlot[1024]，每条 16B：<II I H B B> = hash, str_off, arg_2bit, str_len, base, cat
    [str_off..) String Pool（命令名小写 ASCII 紧凑拼接 + 尾部 NUL 填充）
    total_size = ALIGN8(str_off + str_size)，尾部补 0
    checksum   = CRC32(整包，但 checksum 字段 4 字节按 0 计)
"""
from __future__ import annotations

import hashlib
import re
import struct
import sys
import zlib
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SPEC = ROOT / "rules" / "rules.yaml"
DEFAULT_OUT = ROOT / "rules" / "cmdi_rules.blob"
SELFTEST_NAME = "selftest.tsv"

SLOT_COUNT = 1024  # 2^n，负载 432/1024 = 0.422
EXPECTED_RULES = 437


def _load_c_schema():
    """规范常量单一来源：直接从 C 头（cmdi_v2.h / cmdi_internal.h）解析，不在此重复定义。"""
    api = (ROOT / "include" / "cmdi_v2.h").read_text(encoding="utf-8")
    internal = (ROOT / "src" / "cmdi_internal.h").read_text(encoding="utf-8")

    def grab(pattern, text, what):
        m = re.search(pattern, text)
        if not m:
            raise SystemExit(f"rulec: cannot parse {what} from C header (schema drift?)")
        return m.group(1)

    magic = int(grab(r"#define\s+CMDI_RULESET_MAGIC\s+0x([0-9A-Fa-f]+)u?", api, "CMDI_RULESET_MAGIC"), 16)
    fmt_ver = int(grab(r"#define\s+CMDI_RULESET_FORMAT_VERSION\s+(\d+)u?", api, "CMDI_RULESET_FORMAT_VERSION"))
    feat = int(grab(r"#define\s+CMDI_FEAT_ALL\s+\(0x([0-9A-Fa-f]+)u?\)", internal, "CMDI_FEAT_ALL"), 16)
    num_cats = int(grab(r"#define\s+CMDI_NUM_CATEGORIES\s+(\d+)", internal, "CMDI_NUM_CATEGORIES"))

    def enum_vals(prefix):
        return {m.group(1): int(m.group(2))
                for m in re.finditer(rf"^\s*({prefix}[A-Z0-9_]+)\s*=\s*(\d+)\s*,?", internal, re.M)}

    return magic, fmt_ver, feat, num_cats, enum_vals("CAT_"), enum_vals("ARG_")


MAGIC, FORMAT_VERSION, FEAT_FLAGS, NUM_CATS, _CATS, _ARGS = _load_c_schema()

# YAML 键名 -> C enum 名（编号值来自 C 头，确保 C/Python 只有一份 schema 定义）
_CAT_SPEC = {
    "passthrough": "CAT_PASSTHROUGH", "query": "CAT_QUERY", "read": "CAT_FILE_READ",
    "net": "CAT_NET_OUT", "interp": "CAT_EXEC_INTERP", "decode": "CAT_DECODE",
    "write": "CAT_WRITE_PRIV", "exec": "CAT_EXEC_DIRECT", "archive": "CAT_ARCHIVE",
    "destroy": "CAT_DESTROY", "env": "CAT_ENV",
}
_ARG_SPEC = {
    "plain": "ARG_PLAIN", "path": "ARG_PATH_SYS", "opt": "ARG_OPT_EXEC",
    "url": "ARG_URL_IP", "var": "ARG_VAR_EXP", "glob": "ARG_GLOB",
}
try:
    CATMAP = {k: _CATS[v] for k, v in _CAT_SPEC.items()}
    ARGMAP = {k: _ARGS[v] for k, v in _ARG_SPEC.items()}
except KeyError as e:
    raise SystemExit(f"rulec: C header missing enum member {e} (schema drift?)")
if any(v >= NUM_CATS for v in CATMAP.values()):
    raise SystemExit("rulec: category enum value out of range")

# v3 syntax_params（4 字节，依次为 obf_unknown_cmd / redirect_base / encoded_score / decode_max_depth）
SYNTAX_PARAMS = [110, 25, 150, 2]

ARG_SLOTS = 16  # uint32 arg_2bit 的 2-bit 槽位数（与 CmdiSlot.arg_2bit 布局一致）
HDR_FMT = f"<12I4B{NUM_CATS * NUM_CATS}B"
HDR_SIZE = struct.calcsize(HDR_FMT)          # 308（与 CmdiHeader 静态断言一致）
SLOT_FMT = "<IIIHBB"
SLOT_SIZE = struct.calcsize(SLOT_FMT)        # 16（与 CmdiSlot 静态断言一致）
ALIGN8 = lambda x: (x + 7) & ~7

WEIGHT_LUT = [0, 15, 45, 80]  # 规则包评分配置（编译进包头，引擎只读取）


# 有向邻接矩阵：prev -> cur 加分（0 表示无链式关系），编译进规则包头 NUM_CATS^2 字节
ADJ = {
    ("query", "net"): 65,      # id; curl ...
    ("read", "net"): 70,       # cat /etc/passwd | curl
    ("decode", "interp"): 85,  # base64 -d | sh
    ("net", "interp"): 60,     # curl ... | sh
    ("net", "exec"): 55,       # curl -o x; chmod ...
    ("net", "write"): 40,
    ("decode", "exec"): 70,
    ("decode", "net"): 45,
    ("archive", "net"): 60,    # tar czf - /etc | nc
    ("read", "interp"): 40,    # cat x | sh
    ("write", "exec"): 50,     # chmod +x x; ./x
    ("write", "interp"): 45,
    ("env", "net"): 35,
    ("env", "interp"): 35,
    ("interp", "interp"): 40,  # sh -c '... sh ...'
    ("interp", "net"): 35,
    ("interp", "read"): 20,
    ("interp", "query"): 20,
    # 包装器（exec）解包后的命令已按完整基础分计分，不再叠加到 read/query/write
    ("exec", "net"): 30,
    ("exec", "interp"): 30,
    ("exec", "destroy"): 30,
}


def fnv1a32(data: bytes) -> int:
    h = 2166136261
    for b in data:
        h ^= b
        h = (h * 16777619) & 0xFFFFFFFF
    return h or 1


def _strip_comment(line: str) -> str:
    """去掉行尾 # 注释（引号内的 # 保留）。"""
    out, quote = [], None
    for ch in line:
        if quote:
            out.append(ch)
            if ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
            out.append(ch)
        elif ch == "#":
            break
        else:
            out.append(ch)
    return "".join(out).rstrip()


def _unquote(s: str) -> str:
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "'\"":
        return s[1:-1]
    return s


def _parse_weights(val: str, ln: int, errors: list[str]) -> list[int]:
    weights = [0] * ARG_SLOTS
    if val in ("", "-", "{}"):
        return weights
    if not (val.startswith("{") and val.endswith("}")):
        errors.append(f"line {ln}: weights must be a flow mapping like {{path: 2, var: 1}}")
        return weights
    body = val[1:-1].strip()
    if not body:
        return weights
    for tok in body.split(","):
        if ":" not in tok:
            errors.append(f"line {ln}: malformed weight entry {tok.strip()!r}")
            continue
        key, tier = (x.strip() for x in tok.split(":", 1))
        if key not in ARGMAP:
            errors.append(f"line {ln}: unknown weight type {key!r}")
        elif tier not in ("1", "2", "3"):
            errors.append(f"line {ln}: weight {key} tier must be 1/2/3, got {tier!r}")
        elif weights[ARGMAP[key]]:
            errors.append(f"line {ln}: duplicate weight type {key!r}")
        else:
            weights[ARGMAP[key]] = int(tier)
    return weights


def parse_spec(path: Path):
    """解析 rules.yaml（受限 YAML 子集：顶层 rules: 列表，每项为 name/base/cat/weights）。"""
    errors: list[str] = []
    raw_entries: list[tuple[int, dict[str, tuple[str, int]]]] = []
    cur = None
    cur_ln = 0
    in_rules = False

    for ln, raw in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
        line = _strip_comment(raw)
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        body = line.strip()
        if indent == 0:
            if body == "rules:":
                in_rules = True
            else:
                errors.append(f"line {ln}: unexpected top-level entry {body!r} (expected 'rules:')")
            continue
        if not in_rules:
            errors.append(f"line {ln}: rule entry before 'rules:'")
            continue
        if body == "-" or body.startswith("- "):
            if cur is not None:
                raw_entries.append((cur_ln, cur))
            cur, cur_ln = {}, ln
            body = body[1:].strip()
            if not body:
                continue
        elif cur is None:
            errors.append(f"line {ln}: expected list item starting with '- '")
            continue
        if ":" not in body:
            errors.append(f"line {ln}: expected 'key: value'")
            continue
        key, val = (x.strip() for x in body.split(":", 1))
        if key in cur:
            errors.append(f"line {ln}: duplicate key {key!r}")
        elif key not in ("name", "base", "cat", "weights"):
            errors.append(f"line {ln}: unknown key {key!r}")
        else:
            cur[key] = (val, ln)
    if cur is not None:
        raw_entries.append((cur_ln, cur))
    if not in_rules:
        raise SystemExit(f"{path}: missing top-level 'rules:'")

    rules = []
    for ln, e in raw_entries:
        for req in ("name", "base", "cat"):
            if req not in e:
                errors.append(f"line {ln}: rule missing required key {req!r}")
        if "name" not in e or "base" not in e or "cat" not in e:
            continue
        name = _unquote(e["name"][0])
        base = e["base"][0]
        cat = e["cat"][0]
        if not name or not name.isascii() or name != name.lower() or len(name) > 63:
            errors.append(f"line {ln}: invalid name {name!r}")
        if any(ord(c) < 0x21 or ord(c) > 0x7E for c in name):
            errors.append(f"line {ln}: non-printable name {name!r}")
        if not base.isdigit() or not (0 <= int(base) <= 100):
            errors.append(f"line {ln}: invalid base {base!r}")
        if cat not in CATMAP:
            errors.append(f"line {ln}: invalid category {cat!r} (expected one of: {', '.join(CATMAP)})")
        weights = _parse_weights(e["weights"][0], ln, errors) if "weights" in e else [0] * ARG_SLOTS
        rules.append((name, int(base), CATMAP.get(cat, 0), weights, ln))

    dups = [n for n, c in Counter(r[0] for r in rules).items() if c > 1]
    if dups:
        errors.append("duplicate names: " + ", ".join(sorted(dups)))
    if errors:
        raise SystemExit("\n".join(errors))
    if len(rules) != EXPECTED_RULES:
        raise SystemExit(f"rule count = {len(rules)}, expected {EXPECTED_RULES} "
                         f"(delta {EXPECTED_RULES - len(rules)})")
    if len(rules) > SLOT_COUNT * 7 // 10:
        raise SystemExit("load factor too high for open addressing table")
    return rules


def compile_blob(rules) -> tuple[bytes, dict]:
    slot_cnt = SLOT_COUNT
    hash_mask = slot_cnt - 1
    hash_off = ALIGN8(HDR_SIZE)
    assert hash_off == 312

    # 字符串池
    pool = bytearray()
    placements = []
    for name, base, cat, weights, _ln in rules:
        off = len(pool)
        b = name.encode("ascii")
        pool += b
        placements.append((name, off, b, base, cat, weights))
    pool += b"\x00"
    str_size = len(pool)
    str_off = ALIGN8(hash_off + slot_cnt * SLOT_SIZE)
    total = ALIGN8(str_off + str_size)

    blob = bytearray(total)
    # 槽表（开放寻址线性探测）
    slots = [(0, 0, 0, 0, 0, 0)] * slot_cnt
    for name, off, b, base, cat, weights in placements:
        h = fnv1a32(b)
        packed = 0
        for i, w in enumerate(weights):
            packed |= (w & 3) << (i * 2)
        idx = h & hash_mask
        while slots[idx][0] != 0:
            idx = (idx + 1) & hash_mask
        slots[idx] = (h, off, packed, len(b), base, cat)
    for i, s in enumerate(slots):
        if s[0] == 0:
            continue
        struct.pack_into(SLOT_FMT, blob, hash_off + i * SLOT_SIZE, *s)
    blob[str_off:str_off + str_size] = pool

    adj = bytearray(NUM_CATS * NUM_CATS)
    for (p, c), v in ADJ.items():
        adj[CATMAP[p] * NUM_CATS + CATMAP[c]] = v

    params_u32 = (SYNTAX_PARAMS[0] & 0xFF) | ((SYNTAX_PARAMS[1] & 0xFF) << 8) | \
                 ((SYNTAX_PARAMS[2] & 0xFF) << 16) | ((SYNTAX_PARAMS[3] & 0xFF) << 24)
    header = struct.pack(
        HDR_FMT,
        MAGIC, FORMAT_VERSION, 0, len(rules), total, 0,
        hash_mask, hash_off, str_off, str_size, FEAT_FLAGS, params_u32,
        *WEIGHT_LUT, *adj,
    )
    assert len(header) == HDR_SIZE
    blob[0:HDR_SIZE] = header

    # CRC32：checksum 字段(偏移 20)按 0 计
    crc = zlib.crc32(bytes(blob)) & 0xFFFFFFFF
    struct.pack_into("<I", blob, 20, crc)

    stats = dict(
        rules=len(rules),
        slots=slot_cnt,
        load=len(rules) / slot_cnt,
        header=HDR_SIZE,
        slot_bytes=slot_cnt * SLOT_SIZE,
        str_size=str_size,
        hash_off=hash_off,
        str_off=str_off,
        total=total,
        crc32=crc,
        by_cat=dict(sorted(Counter(r[2] for r in rules).items())),
    )
    return bytes(blob), stats


SELFTEST_KINDS = {"eval", "blob"}
SELFTEST_STATUS = {"OK", "ARG", "IO", "SIZE", "MAGIC", "VERSION", "LAYOUT", "CHECKSUM", "CONTENT", "ALLOC"}
SELFTEST_MUTATIONS = {"truncated", "bit-flip-tail", "bad-magic", "bad-version",
                      "old-version-v2", "bad-hash-mask", "pristine-copy"}


def check_selftest(path: Path):
    """校验 CLI --selftest 的用例数据文件（6 列 TSV；用例数据外置，不内嵌在源码中）。"""
    errors = []
    eval_n = blob_n = 0
    seen = set()
    if not path.exists():
        return [f"missing {path}"], 0, 0
    for ln, raw in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
        line = raw.rstrip("\r")
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) != 6:
            errors.append(f"selftest line {ln}: expected 6 tab-separated fields")
            continue
        kind, name, value, mn, mx, _note = parts
        if kind not in SELFTEST_KINDS:
            errors.append(f"selftest line {ln}: unknown kind {kind!r}")
            continue
        if not name:
            errors.append(f"selftest line {ln}: empty name")
        if (kind, name) in seen:
            errors.append(f"selftest line {ln}: duplicate {kind}/{name}")
        seen.add((kind, name))
        if kind == "eval":
            eval_n += 1
            if not value:
                errors.append(f"selftest line {ln}: empty payload")
            if not (mn.isdigit() and mx.isdigit()):
                errors.append(f"selftest line {ln}: min/max must be integers")
            elif not (0 <= int(mn) <= int(mx) <= 300):
                errors.append(f"selftest line {ln}: invalid score range {mn}..{mx}")
        else:
            blob_n += 1
            if name not in SELFTEST_MUTATIONS:
                errors.append(f"selftest line {ln}: unknown mutation {name!r}")
            if value not in SELFTEST_STATUS:
                errors.append(f"selftest line {ln}: unknown expected status {value!r}")
    if eval_n == 0:
        errors.append("selftest: no eval cases")
    if blob_n == 0:
        errors.append("selftest: no blob cases")
    return errors, eval_n, blob_n


def main(argv):
    args = argv[1:]
    check = "--check" in args
    args = [a for a in args if a != "--check"]
    spec = Path(args[0]) if len(args) >= 1 else DEFAULT_SPEC
    out = Path(args[1]) if len(args) >= 2 else DEFAULT_OUT

    rules = parse_spec(spec)
    blob, st = compile_blob(rules)

    if check:
        if not out.exists():
            print(f"missing {out}", file=sys.stderr)
            return 1
        cur = out.read_bytes()
        if cur != blob:
            print(f"MISMATCH: {out} is stale vs {spec} (rebuild: make rules)", file=sys.stderr)
            return 1
        print(f"OK: {out} matches {spec} sha256={hashlib.sha256(blob).hexdigest()[:16]}")
        st_path = out.parent / SELFTEST_NAME
        st_errors, st_eval, st_blob = check_selftest(st_path)
        if st_errors:
            print("\n".join(st_errors), file=sys.stderr)
            return 1
        print(f"OK: {st_path} (eval={st_eval} blob={st_blob} cases)")
        return 0

    if not out.parent.exists():
        out.parent.mkdir(parents=True)
    out.write_bytes(blob)
    print(f"wrote {out}\n"
          f"  rules={st['rules']} slots={st['slots']} (load={st['load']:.3f})\n"
          f"  header={st['header']}B slot_table={st['slot_bytes']}B pool={st['str_size']}B\n"
          f"  layout: hash_off={st['hash_off']} str_off={st['str_off']} total={st['total']}B "
          f"({st['total']/1024:.2f} KiB)\n"
          f"  crc32=0x{st['crc32']:08x} sha256={hashlib.sha256(blob).hexdigest()[:16]}\n"
          f"  categories={st['by_cat']}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
