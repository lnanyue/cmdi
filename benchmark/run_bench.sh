#!/usr/bin/env bash
# 可复现 Stage B 基准：BlazeHTTP 全量（仅命令注入引擎）+ 黑样本分类统计
# 用法：BLAZEHTTP_DIR=/path/to/blazehttp bash benchmark/run_bench.sh
set -euo pipefail
cd "$(dirname "$0")/.."
BLAZE="${BLAZEHTTP_DIR:-/tmp/blazehttp}"
TC="$BLAZE/testcases"
if [ ! -d "$TC" ]; then
  echo "BlazeHTTP testcases not found: $TC" >&2
  echo "git clone https://github.com/chaitin/blazeHTTP $BLAZE  # commit afc88a94d03db1cd52156c34c3c9c58053c9f658" >&2
  exit 1
fi
make rules bench >/dev/null
mkdir -p benchmark/results
./build/blaze_run -r rules/cmdi_rules.blob "$TC" > benchmark/results/blazehttp.tsv 2> benchmark/results/blazehttp.stderr
cat benchmark/results/blazehttp.stderr
python3 benchmark/classify_blacks.py "$TC" benchmark/results/blazehttp.tsv benchmark/classification.tsv
python3 - <<'PY'
import json
from collections import Counter
rows = [l.split('\t') for l in open('benchmark/results/blazehttp.tsv', encoding='utf-8', errors='replace').read().splitlines()[1:]]
white = [r for r in rows if r[0] == '0']; black = [r for r in rows if r[0] == '1']
summary = {'files_total': len(rows), 'white': len(white), 'black': len(black), 'thresholds': {}}
for th in (40, 50, 60, 80, 100, 120):
    w = sum(1 for r in white if int(r[2]) >= th); b = sum(1 for r in black if int(r[2]) >= th)
    summary['thresholds'][str(th)] = {'white_fp': w, 'white_fpr': round(w / len(white), 6),
                                      'black_tp': b, 'black_tpr': round(b / len(black), 4)}
    print(f"th={th}: whiteFP={w} ({w/len(white)*100:.4f}%) blackTP={b}/{len(black)}")
json.dump(summary, open('benchmark/results/blazehttp_summary.json', 'w'), indent=1, ensure_ascii=False)
cls = [l.split('\t') for l in open('benchmark/classification.tsv', encoding='utf-8').read().splitlines()[1:]]
by, hit = Counter(), Counter()
for r in cls:
    by[r[1]] += 1
    if int(r[2]) >= 60: hit[r[1]] += 1
for k in sorted(by):
    print(f"class={k:5s} total={by[k]:3d} hit@60={hit[k]:3d} recall={hit[k]/by[k]:.3f}")
PY
