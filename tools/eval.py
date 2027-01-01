#!/usr/bin/env python3
"""在 corpus/corpus.tsv 上对照评测原始实现（baseline）与修复版（fixed V3）。

基线解析器对超长单 Token 会死循环（见 AUDIT.md D5），因此基线按单条用例子进程 + 超时执行，
超时记 score=0 / level=HANG，并将该缺陷单列。
输出：results/metrics.json、results/report.md、results/base.tsv、results/fixed.tsv
"""
import json
import os
import subprocess
import tempfile
import time
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUILD = ROOT / "build"
RES = ROOT / "results"
CORPUS = ROOT / "corpus" / "corpus.tsv"
ADV_CORPUS = ROOT / "corpus" / "syntax_adv.tsv"
HARD_CORPUS = ROOT / "corpus" / "benign_hard.tsv"
BLOB = ROOT / "rules" / "cmdi_rules.blob"
FIXED_BIN = BUILD / "cmdi"
BASE_BIN = BUILD / "baseline_runner"
THRESHOLDS = [40, 60, 80, 100, 120]
ALARM_T = 60


def read_tsv(path):
    """读取 label/tech/payload 三列语料 TSV（跳过空行与 # 注释）。"""
    rows = []
    for ln in path.read_text(encoding="utf-8").splitlines():
        if ln and not ln.startswith("#"):
            label, tech, payload = ln.split("\t", 2)
            rows.append((int(label), tech, payload))
    return rows


def load_corpus():
    return read_tsv(CORPUS)


def run_tsv(path):
    """用 fixed 引擎跑语料 TSV，返回逐行结果（label tech score level reason cmd）。"""
    p = subprocess.run([str(FIXED_BIN), "-r", str(BLOB), "-f", str(path)],
                       capture_output=True, text=True, check=True)
    return [ln.split("\t") for ln in p.stdout.splitlines()]


def run_fixed(rows):
    subprocess.run([str(FIXED_BIN), "-r", str(BLOB), "--selftest"], capture_output=True, text=True, check=True)
    parsed = run_tsv(CORPUS)
    assert len(parsed) == len(rows), (len(parsed), len(rows))
    res = []
    for (label, tech, payload), f in zip(rows, parsed):
        assert int(f[0]) == label and f[1] == tech, (f[:2], label, tech)
        res.append(dict(score=int(f[2]), level=f[3], reason=f[4], cmd=f[5]))
    return res


def run_adv():
    """Stage A 语法/方言对抗集（35 条，全部为恶意）：不依赖 baseline，仅看 fixed 命中。"""
    if not ADV_CORPUS.exists():
        return dict(total=0, hit=0, tsr=0.0, miss=[])
    rows = read_tsv(ADV_CORPUS)
    parsed = run_tsv(ADV_CORPUS)
    assert len(parsed) == len(rows), (len(parsed), len(rows))
    hit = sum(1 for f in parsed if int(f[2]) >= ALARM_T)
    miss = [f"{rows[i][2]} (score={f[2]})" for i, f in enumerate(parsed) if int(f[2]) < ALARM_T]
    return dict(total=len(rows), hit=hit, tsr=round(hit / len(rows), 4), miss=miss)


def run_hard_benign():
    """困难正常样本集（90 条：代码/文档/日志/URL/自然语言等，全 label=0）：只看 fixed 误报。"""
    if not HARD_CORPUS.exists():
        return dict(total=0, fp=0, fpr=0.0, fp_items=[])
    rows = read_tsv(HARD_CORPUS)
    parsed = run_tsv(HARD_CORPUS)
    assert len(parsed) == len(rows), (len(parsed), len(rows))
    fp_items = [dict(technique=tech, score=int(f[2]), reason=f[4], cmd=f[5], payload=payload)
                for (_l, tech, payload), f in zip(rows, parsed) if int(f[2]) >= ALARM_T]
    return dict(total=len(rows), fp=len(fp_items),
                fpr=round(len(fp_items) / len(rows), 4) if rows else 0.0, fp_items=fp_items)


def run_baseline(rows, timeout=1.0):
    res = []
    with tempfile.TemporaryDirectory() as td:
        tf = Path(td) / "one.tsv"
        for label, tech, payload in rows:
            tf.write_text(f"{label}\t{tech}\t{payload}\n", encoding="utf-8")
            try:
                p = subprocess.run([str(BASE_BIN), str(tf)], capture_output=True, text=True, timeout=timeout)
                parts = p.stdout.rstrip("\n").split("\t")
                # label tech payload score level cmd
                res.append(dict(score=int(parts[3]), level=parts[4], reason="-", cmd=parts[5]))
            except subprocess.TimeoutExpired:
                res.append(dict(score=0, level="HANG", reason="PARSER_INFINITE_LOOP", cmd="-"))
    return res


def metrics(rows, res, t):
    mal = [(c, r) for c, r in zip(rows, res) if c[0] == 1]
    ben = [(c, r) for c, r in zip(rows, res) if c[0] == 0]
    tp = sum(1 for c, r in mal if r["score"] >= t)
    fp = sum(1 for c, r in ben if r["score"] >= t)
    return dict(t=t, tp=tp, mal=len(mal), fn=len(mal) - tp,
                fp=fp, ben=len(ben), tn=len(ben) - fp,
                tpr=round(tp / len(mal), 4), fpr=round(fp / len(ben), 4))


def family_table(rows, res, t):
    fam = defaultdict(lambda: [0, 0])
    for c, r in zip(rows, res):
        if c[0] != 1:
            continue
        fam[c[1]][1] += 1
        if r["score"] >= t:
            fam[c[1]][0] += 1
    return {k: dict(hit=v[0], total=v[1], recall=round(v[0] / v[1], 3)) for k, v in fam.items()}


def bench(cmd_prefix, corpus_path, iters):
    p = subprocess.run(cmd_prefix + ["-b", str(corpus_path), str(iters)],
                       capture_output=True, text=True, check=True)
    line = p.stdout.strip()
    ns = float(line.split("avg=")[1].split("ns/eval")[0].strip())
    return line, ns


def main():
    rows = load_corpus()
    if not RES.exists():
        RES.mkdir()
    fixed = run_fixed(rows)
    adv = run_adv()
    hard = run_hard_benign()
    t0 = time.time()
    base = run_baseline(rows)
    t_base = time.time() - t0

    assert len(fixed) == len(base) == len(rows)

    # 保存逐条结果
    with open(RES / "fixed.tsv", "w", encoding="utf-8") as f:
        f.write("label\ttechnique\tscore\tlevel\treason\tcmd\n")
        for c, r in zip(rows, fixed):
            f.write(f"{c[0]}\t{c[1]}\t{r['score']}\t{r['level']}\t{r['reason']}\t{r['cmd']}\n")
    with open(RES / "base.tsv", "w", encoding="utf-8") as f:
        f.write("label\ttechnique\tscore\tlevel\treason\tcmd\n")
        for c, r in zip(rows, base):
            f.write(f"{c[0]}\t{c[1]}\t{r['score']}\t{r['level']}\t{r['reason']}\t{r['cmd']}\n")

    m_fixed = [metrics(rows, fixed, t) for t in THRESHOLDS]
    m_base = [metrics(rows, base, t) for t in THRESHOLDS]
    fam_fixed = family_table(rows, fixed, ALARM_T)
    fam_base = family_table(rows, base, ALARM_T)

    fixed_miss = [(c[1], c[2], r["score"], r["reason"]) for c, r in zip(rows, fixed)
                  if c[0] == 1 and r["score"] < ALARM_T]
    fixed_fp = [(c[1], c[2], r["score"], r["reason"], r["cmd"]) for c, r in zip(rows, fixed)
                if c[0] == 0 and r["score"] >= ALARM_T]
    base_fp = [(c[1], c[2], r["score"], r["reason"]) for c, r in zip(rows, base)
               if c[0] == 0 and r["score"] >= ALARM_T]
    hangs = [(c[1], len(c[2]), r["score"]) for c, r in zip(rows, base) if r["level"] == "HANG"]

    # 延迟基准：fixed 用全量语料；baseline 排除会触发死循环的超长 Token 样本
    info_out = subprocess.run([str(FIXED_BIN), "-r", str(BLOB), "--info"], capture_output=True, text=True, check=True).stdout
    no_hang_path = BUILD / "corpus_nohang.tsv"
    with open(no_hang_path, "w", encoding="utf-8") as f:
        for ln in CORPUS.read_text(encoding="utf-8").splitlines():
            if ln.startswith("#") or not ln:
                continue
            label, tech, payload = ln.split("\t", 2)
            if len(payload.encode()) > 4000:
                continue
            f.write(ln + "\n")
    fixed_bench_line, fixed_ns = bench([str(FIXED_BIN), "-r", str(BLOB)], CORPUS, 300000)
    base_bench_line, base_ns = bench([str(BASE_BIN)], no_hang_path, 300000)

    out = dict(
        corpus=dict(total=len(rows), malicious=sum(1 for c in rows if c[0] == 1),
                    benign=sum(1 for c in rows if c[0] == 0)),
        alarm_threshold=ALARM_T,
        fixed=dict(thresholds=m_fixed, families=fam_fixed, miss=fixed_miss, fp=fixed_fp,
                   bench_line=fixed_bench_line, ns_per_eval=fixed_ns),
        syntax_adv=adv,
        hard_benign=hard,
        baseline=dict(thresholds=m_base, families=fam_base, fp=base_fp, hangs=hangs,
                      bench_line=base_bench_line, ns_per_eval=base_ns, run_seconds=round(t_base, 2)),
        info=info_out,
    )
    (RES / "metrics.json").write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")

    def thr_rows(ms):
        return "\n".join(f"| {m['t']} | {m['tp']}/{m['mal']} ({m['tpr']*100:.1f}%) | "
                         f"{m['fp']}/{m['ben']} ({m['fpr']*100:.1f}%) |" for m in ms)

    all_techs = sorted(set(list(fam_fixed) + list(fam_base)))
    fam_rows = "\n".join(
        f"| {k} | {fam_base.get(k,{}).get('hit',0)}/{fam_base.get(k,{}).get('total',0)} "
        f"({fam_base.get(k,{}).get('recall',0)*100:.0f}%) | "
        f"{fam_fixed.get(k,{}).get('hit',0)}/{fam_fixed.get(k,{}).get('total',0)} "
        f"({fam_fixed.get(k,{}).get('recall',0)*100:.0f}%) |" for k in all_techs)

    miss_md = "\n".join(f"| {t} | `{p}` | {s} | {r} |" for t, p, s, r in fixed_miss) or "| - | - | - | - |"
    fp_md = "\n".join(f"| {t} | `{p}` | {s} | {r} | {c} |" for t, p, s, r, c in fixed_fp) or "| - | - | - | - | - |"
    base_fp_md = "\n".join(f"| {t} | `{p}` | {s} | {r} |" for t, p, s, r in base_fp)
    hang_md = "\n".join(f"| {t} | {n} | {s} |" for t, n, s in hangs) or "| - | - | - |"

    md = f"""# 评测结果（自动生成：tools/eval.py）

语料：`corpus/corpus.tsv`，共 {len(rows)} 条（恶意 {out['corpus']['malicious']} / 正常 {out['corpus']['benign']}），
输入为**参数值形态**的原始片段（未做 URL 解码，按引擎契约由上层解码后传入）。判定阈值：score ≥ {ALARM_T}（MEDIUM 及以上）。

## 1. 总体指标（原版 baseline vs 修复版 fixed）

| 阈值 score≥ | baseline TPR | baseline FPR |
| :--- | :--- | :--- |
{thr_rows(m_base)}

| 阈值 score≥ | fixed V3 TPR | fixed V3 FPR |
| :--- | :--- | :--- |
{thr_rows(m_fixed)}

- 关键点（阈值 60）：baseline 命中 {m_base[1]['tp']}/{m_base[1]['mal']}（{m_base[1]['tpr']*100:.1f}%），误报 {m_base[1]['fp']}/{m_base[1]['ben']}（{m_base[1]['fpr']*100:.1f}%）；
  修复版命中 {m_fixed[1]['tp']}/{m_fixed[1]['mal']}（{m_fixed[1]['tpr']*100:.1f}%），误报 {m_fixed[1]['fp']}/{m_fixed[1]['ben']}（{m_fixed[1]['fpr']*100:.1f}%）。
- 基线在 {len(rows)} 条中有 {len(hangs)} 条**解析器死循环**（1s 超时被强杀，按未命中计）：

| 用例类型 | 输入长度 | 基线 score |
| :--- | :--- | :--- |
{hang_md}

## 2. 分技术族召回率（阈值 60）

| 技术族 | baseline | fixed V3 |
| :--- | :--- | :--- |
{fam_rows}

## 3. 修复版残余漏报（{len(fixed_miss)} 条）

| 类型 | 载荷 | score | reason |
| :--- | :--- | :--- | :--- |
{miss_md}

说明：`standalone` 分组是参数值**整体等于一条命令**且无任何分隔符/参数高危档位。规则对无分隔符首命令做 `base/4` 折扣
（用于压低“sudo apt-get update”这类正常命令示例文本的误报）；V3.5.1 起，整段输入就是单条裸侦察命令
（`id` / `whoami` / `uname` / `printenv`，基础分 ≥ 60）时不再折扣：裸 `id`=60、`whoami`=85 均可命中，
其余同形 token（`js` / `sh` / `ps` 等同时是语言名或配置缩写的命令）仍保留折扣以免 JSON 配置值误报；
`curl/wget <url>` 裸命令为 58 分（距阈值 2 分，需上层参数名/上下文策略补足）。带分隔符（`; whoami`=85、`; id`=60）均正常命中。

## 4. 修复版误报（{len(fixed_fp)} 条）

| 类型 | 载荷 | score | reason | matched_cmd |
| :--- | :--- | :--- | :--- | :--- |
{fp_md}

说明：V3 经“`/etc` 元数据路径（hosts/hostname/resolv.conf/os-release 等）不计敏感路径档位”后，原唯一误报 `sudo cat /etc/hosts` 降为 LOW（45 分，低于阈值 60，仍记录特征）。读取凭据/持久化文件（`/etc/passwd`、`/etc/shadow`、`/etc/cron.d/` 等）仍按敏感路径计 80 分档。

## 5. 基线误报（阈值 60，共 {len(base_fp)} 条）

| 类型 | 载荷 | score | 触发命令 |
| :--- | :--- | :--- | :--- |
{base_fp_md}

## 6. 语法/方言对抗集（Stage A，35 条全恶意）

`corpus/syntax_adv.tsv`：复合语句保留字（if/for/while/until/case/function/`{{ }}`）、赋值前缀、子壳、管道、
ANSI-C 八进制与 `$'...'`、变量拼接（`c${{x}}at`）、cmd 方言（`%COMSPEC%`、`%VAR:~i,j%`、`!VAR!`、`for /f`、`^` 转义）、
PowerShell/编码载荷（`-enc`/`-EncodedCommand` base64→UTF-16LE 递归）等。阈值 score ≥ {ALARM_T}：

- 命中 **{adv['hit']}/{adv['total']}**（TSR **{adv['tsr']*100:.1f}%**）；未命中：{('`' + '`、`'.join(adv['miss']) + '`') if adv['miss'] else '无'}

## 7. 困难正常样本集（hard benign，{hard['total']} 条）

`corpus/benign_hard.tsv`：JS/TS/Python/Java/Go 代码片段、SQL、JSON/YAML/环境变量、URL/邮箱、自然语言、日志/UA/HTTP 头、HTML、中文文本、常见文档命令与编码串，全部 label=0。阈值 score ≥ {ALARM_T}：

- 误报 **{hard['fp']}/{hard['total']}**（FPR **{hard['fpr']*100:.1f}%**）
{('  - 误报明细：' + '；'.join(f"`{x['payload'][:50]}`（{x['score']}，{x['reason']}）" for x in hard['fp_items'])) if hard['fp_items'] else '  - 误报明细：无'}

## 8. 性能与内存

- 规则包为独立文件 `rules/cmdi_rules.blob`（运行期加载并校验），构建库不含规则数据：

```
{info_out.strip()}
```

- 延迟基准（300,000 次评估，语料混合长度）：
  - fixed V3  ：`{fixed_bench_line}`（{fixed_ns:.1f} ns/eval）
  - baseline ：`{base_bench_line}`（{base_ns:.1f} ns/eval，已排除会死循环的超长 Token 样本）
  - 说明：baseline 内置规则仅 7 条、哈希槽 64；fixed 为 437 条规则、1024 槽，仍为常数时间查表。
"""
    (RES / "report.md").write_text(md, encoding="utf-8")

    print(json.dumps(dict(
        fixed_60=m_fixed[1], base_60=m_base[1], hangs=len(hangs),
        fixed_miss=len(fixed_miss), fixed_fp=len(fixed_fp), base_fp=len(base_fp),
        fixed_ns=fixed_ns, base_ns=base_ns, adv=adv, hard_benign=hard,
        fixed_bench=fixed_bench_line, base_bench=base_bench_line,
    ), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
