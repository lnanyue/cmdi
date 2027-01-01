import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCES = [
    ROOT / "corpus" / "corpus.tsv",
    ROOT / "corpus" / "syntax_adv.tsv",
    ROOT / "corpus" / "benign_hard.tsv",
    ROOT / "tests" / "selftest.tsv",
]

def decode_escapes(s: str) -> str:
    out = []
    i = 0
    while i < len(s):
        c = s[i]
        if c == "\\" and i + 1 < len(s):
            n = s[i + 1]
            rep = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\"}.get(n)
            if rep is not None:
                out.append(rep)
                i += 2
                continue
        out.append(c)
        i += 1
    return "".join(out)

def main() -> int:
    outdir = Path(sys.argv[1])
    outdir.mkdir(parents=True, exist_ok=True)
    n = 0
    for src in SOURCES:
        if not src.exists():
            continue
        for line in src.read_text(encoding="utf-8").splitlines():
            if not line or line.startswith("#"):
                continue
            parts = line.split("\t")
            payload_field = parts[2] if len(parts) >= 3 else parts[1]
            payload = decode_escapes(payload_field)
            if not payload or len(payload.encode()) > 8192:
                continue
            (outdir / f"seed_{n:04d}").write_bytes(payload.encode("utf-8"))
            n += 1
    print(f"fuzz seeds: {n}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
