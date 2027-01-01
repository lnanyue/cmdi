#!/usr/bin/env python3
import json
import sys
from pathlib import Path

METRICS = Path(__file__).resolve().parent.parent / "results" / "metrics.json"

def main() -> int:
    m = json.loads(METRICS.read_text(encoding="utf-8"))
    fails = []
    corpus = m["corpus"]
    if (corpus["malicious"], corpus["benign"]) != (170, 122):
        fails.append(f"corpus size changed: malicious={corpus['malicious']} benign={corpus['benign']}")
    t60 = next(t for t in m["fixed"]["thresholds"] if t["t"] == 60)
    if t60["tp"] != 170:
        fails.append(f"TPR regression: tp={t60['tp']}/170 (miss={t60['fn']})")
    if t60["fp"] != 0:
        fails.append(f"FPR regression: fp={t60['fp']}/122")
    adv = m["syntax_adv"]
    if (adv["hit"], adv["total"]) != (35, 35):
        fails.append(f"syntax_adv regression: {adv['hit']}/{adv['total']}")
    hard = m["hard_benign"]
    if (hard["total"], hard["fp"]) != (90, 0):
        fails.append(f"hard_benign regression: fp={hard['fp']}/{hard['total']}")
    ns = m["fixed"]["ns_per_eval"]
    if ns > 2000:
        fails.append(f"latency regression: {ns:.0f} ns/eval > 2000")
    if fails:
        print("METRICS GATE FAILED")
        for f in fails:
            print(" -", f)
        return 1
    print(f"metrics gate OK: TPR 170/170 | FPR 0/122 | adv 35/35 | hard 0/90 | {ns:.0f} ns/eval (<= 2000)")
    return 0

if __name__ == "__main__":
    sys.exit(main())
