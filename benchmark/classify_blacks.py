#!/usr/bin/env python3
"""BlazeHTTP 黑样本（*.black）攻击类型分层归类（可复现）。

BlazeHTTP 的 658 条黑样本混合 SQLi/XSS/XXE/RCE/code-exec 等多种攻击。引擎只面向
“系统命令注入”，因此需先按攻击类型分层，再计算命令注入子集的检出率。

分类优先级（作用于多层解码后的请求全文；URL 3 层 + HTML 实体 + \\uXXXX + \\xXX +
可打印 base64 片段附加解码）：
  xxe > xss > sqli > code > cmd > path > other
  cmd  : shell 分隔符/管道后接命令名、反引号/$() 替换、${IFS}、cmd /c、powershell、
         |sh、|base64 -d、code-exec 函数 (system/exec/popen/shell_exec…)、/vulnerabilities/exec
  code : OGNL/Java 反序列化/Log4j/模板表达式/webshell 源码等非 OS 命令的代码执行
用法：
  python3 benchmark/classify_blacks.py <testcases_dir> [blazehttp.tsv] [out.tsv]
"""
import base64
import html
import re
import sys
import urllib.parse
from collections import Counter
from pathlib import Path

CMDS = (
    r'whoami|id|uname|hostname|ifconfig|ipconfig|net\s+user|ls|dir|cat|type|echo|printf|'
    r'ping|nslookup|dig|curl|wget|nc|ncat|netcat|bash|sh|zsh|cmd|powershell|pwsh|'
    r'python\d?|perl|php|ruby|touch|rm|cp|mv|chmod|chown|sleep|base64|xxd|openssl|'
    r'tar|zip|kill|ps|env|export|systemctl|service|route|arp|telnet|socat|busybox|'
    r'pwd|xargs|nohup|dd|mkfs'
)
RE_XXE = re.compile(r'<!DOCTYPE|<!ENTITY', re.I)
RE_XSS = re.compile(
    r'<script|on(?:error|load|click|mouseover|focus|input|blur|submit)\s*=|javascript:|'
    r'alert\s*\(|prompt\s*\(|confirm\s*\(|<svg|<img[^>]+src\s*=|document\.(?:cookie|domain|write)|'
    r'<iframe|<body[^>]+onload|<object|<embed', re.I)
RE_SQLI = re.compile(
    r"\bunion\b|\bselect\b|\binsert\s+into\b|\bupdate\s+\w+\s+set\b|\bdelete\s+from\b|"
    r"'\s*or\s|'\s*and\s|\bor\s+\d+\s*=\s*\d+|\band\s+\d+\s*=\s*\d+|sleep\s*\(|pg_sleep|"
    r"benchmark\s*\(|waitfor\s+delay|information_schema|extractvalue|updatexml|"
    r"dbms_pipe|xp_dirtree|@@version|;\s*--|'--|chr\s*\(", re.I)
RE_CODE = re.compile(
    r'Runtime|ProcessBuilder|Class\.forName|ScriptEngine|__proto__|constructor\[|'
    r'Object\.prototype|ognl|%\{#|\$\{jndi:|T\(java|javax\.|InvokerTransformer|'
    r'aced0005|ac ed 00 05|ysoserial|CommonsCollections|TemplatesImpl|org\.apache\.|'
    r'getRuntime|@java\.|@org\.|<\?php|\beval\s*\(|preg_replace.*?/e', re.I)
RE_CMD = [
    ('subst', re.compile(r'`[^`]{1,200}`|\$\([^)]{1,200}\)')),
    # 命令名小写匹配（POSIX 命令名大小写敏感；UA 中的 "Touch;" 等不再误命中；Windows 由 win_cmd 单独覆盖）
    ('sep_cmd', re.compile(r'(?:[;|&`]|\$\()\s*(?:[A-Za-z0-9_./-]*/)?(?:' + CMDS + r')(?![\w=])')),
    ('ifs', re.compile(r'\$\{?IFS\}?', re.I)),
    ('win_cmd', re.compile(r'cmd(?:\.exe)?\s*/[ck]|powershell(?:\.exe)?\b|pwsh\b', re.I)),
    ('exec_fn', re.compile(r'(?:^|[^A-Za-z0-9_])(?:system|exec|popen|shell_exec|passthru|proc_open)\s*\(', re.I)),
    ('pipe_shell', re.compile(r'\|\s*(?:ba|z|da)?sh\b|\|\s*(?:python|perl|php)\b|\|\s*base64\s+-d', re.I)),
    ('vuln_exec', re.compile(r'/vulnerabilities/exec', re.I)),
]
RE_PATH = re.compile(r'\.\./|\.\.\\|/etc/passwd|/etc/shadow|/proc/self|boot\.ini|win\.ini|php://|file://|data://|expect://', re.I)
B64 = re.compile(r'[A-Za-z0-9+/]{12,}={0,2}')


def _b64_tails(text):
    out = []
    for m in B64.finditer(text):
        try:
            raw = base64.b64decode(m.group(0) + '==', validate=False)
            if len(raw) >= 6 and sum(32 <= b < 127 or b in (9, 10, 13) for b in raw) / len(raw) > 0.85:
                t = raw.decode('latin1')
                t = re.sub(r'\\u([0-9a-fA-F]{4})', lambda x: chr(int(x.group(1), 16)), t)
                t = re.sub(r'\\x([0-9a-fA-F]{2})', lambda x: chr(int(x.group(1), 16)), t)
                out.append(t)
        except Exception:
            pass
    return out


def decode_all(text):
    for _ in range(3):
        t2 = urllib.parse.unquote_plus(text) if ('%' in text or '+' in text) else text
        if t2 == text:
            break
        text = t2
    text = html.unescape(text)
    text = re.sub(r'\\u([0-9a-fA-F]{4})', lambda m: chr(int(m.group(1), 16)), text)
    text = re.sub(r'\\x([0-9a-fA-F]{2})', lambda m: chr(int(m.group(1), 16)), text)
    # 嵌套 base64（最多 3 轮：base64 -> JSON+\uXXXX -> base64 -> payload）
    extra_all = []
    cur = text
    for _ in range(3):
        tails = _b64_tails(cur)
        if not tails:
            break
        extra_all.extend(tails)
        cur = '\n'.join(tails)
    if extra_all:
        text = text + ' \n' + '\n'.join(extra_all)
    return text


def classify(text):
    if RE_XXE.search(text):
        return 'xxe'
    if RE_XSS.search(text):
        return 'xss'
    if RE_SQLI.search(text):
        return 'sqli'
    if RE_CODE.search(text):
        return 'code'
    if any(rx.search(text) for _n, rx in RE_CMD):
        return 'cmd'
    if RE_PATH.search(text):
        return 'path'
    return 'other'


def main():
    root = Path(sys.argv[1])
    tsv = Path(sys.argv[2]) if len(sys.argv) > 2 else None
    out = Path(sys.argv[3]) if len(sys.argv) > 3 else Path(__file__).with_name('classification.tsv')
    scores = {}
    if tsv and tsv.exists():
        for ln in tsv.read_text(encoding='utf-8', errors='replace').splitlines():
            c = ln.split('\t')
            if len(c) >= 11 and c[0] in ('0', '1'):
                scores[c[1]] = c
    rows = []
    for p in sorted(root.rglob('*.black')):
        raw = p.read_bytes().decode('latin1')
        cls = classify(decode_all(raw))
        rel = str(p.relative_to(root))
        s = scores.get(rel, ['1', rel, '0', '', '-', '-', '-', '-'])
        rows.append((rel, cls, s[2], s[5], s[6], s[7]))
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open('w', encoding='utf-8') as f:
        f.write('path\tclass\tscore\tparam\treason\tcmd\n')
        for r in rows:
            f.write('\t'.join(r) + '\n')
    cnt = Counter(r[1] for r in rows)
    print('classification:', dict(sorted(cnt.items())), '->', out)


if __name__ == '__main__':
    main()
