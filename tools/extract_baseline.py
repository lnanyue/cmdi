#!/usr/bin/env python3
"""从原始设计文档中抽取 C 代码块，生成 baseline/doc_original.inc（仅用于对照评测，不做任何改动）。"""
import re
import sys
from pathlib import Path

if len(sys.argv) < 2:
    sys.exit("usage: extract_baseline.py <cmdi_v2_shell.md>")
MD = Path(sys.argv[1])
OUT = Path(__file__).resolve().parent.parent / "baseline" / "doc_original.inc"

text = MD.read_text(encoding="utf-8")
blocks = re.findall(r"```c\n(.*?)```", text, flags=re.S)
if not blocks:
    sys.exit("no ```c block found")
code = blocks[-1]
OUT.write_text(code, encoding="utf-8")
print(f"extracted {len(code)} bytes -> {OUT}")
