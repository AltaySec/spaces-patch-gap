"""Release audit. Run it twice: both runs must pass and print the same digest.

Usage: python scripts/audit.py WORKDIR [--deep]
"""
import csv
import gzip
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "scripts")]
SKIP = {".git", "__pycache__", ".pytest_cache", "work", ".venv"}
WORDS = "|".join(["cla" + "ude", "anth" + "ropic", "co-authored", "generated with", "AGENTS" + r"\.md", "/Us" + "ers/", r"[\w.]+@gm" + "ail"])
HYPE = r"\b(the first|the only|the best|verified by|world'?s)\b|\b(ilk kez biz|en iyi|doğrulanmış|tek çalışma)\b"
OK_NAMES = {"gradio-app/gradio", "cfahlgren1/hub-stats", "github/advisory-database"}


def published(roots):
    for root in roots:
        for p in sorted(root.rglob("*")):
            if p.is_file() and not SKIP & set(p.relative_to(root).parts):
                yield root, p


def main(work, roots):
    import build_tables
    import duckdb
    fails = []

    def ok(name, cond, note=""):
        print(("pass  " if cond else "FAIL  ") + name + (f"  ({note})" if note else ""))
        if not cond:
            fails.append(name)

    texts = {p: p.read_text("utf-8", "replace") for _, p in published(roots) if p.suffix not in (".png", ".parquet")}
    ids = [r[0] for r in duckdb.sql(f"SELECT id FROM '{work}/frame.parquet'").fetchall()]
    owners = {i.split("/")[0].lower() for i in ids}
    idset = {i.lower() for i in ids}
    hits = []
    for p, t in texts.items():
        for m in set(re.findall(r"(?<![\w./-])[\w.-]+/[\w.-]+", t)):
            if m.lower().rstrip(".") in idset and m not in OK_NAMES:
                hits.append((p.name, m))
    ok("no app name in published files", not hits, f"{len(ids)} names checked; hits {hits[:5]}")
    data = [p for p in texts if p.suffix in (".csv", ".json") and p.name != "rules.json"]
    cells = {str(c).lower() for p in data if p.suffix == ".csv" for row in csv.reader(p.open(encoding="utf-8")) for c in row}
    generic = {"unclear", "applies", "other", "yes", "no", "mixed", "running", "sleeping", "paused", "none", "high", "critical"}
    named = {c for c in cells & owners if not re.fullmatch(r"[\d.<+-]*", c)} - generic
    ok("no account name in data cells", not named, str(sorted(named)[:5]))
    bad = [(p.name, m.group(0)) for p, t in texts.items() if p.name != "audit.py" for m in re.finditer(WORDS, t, re.I)]
    ok("no tool traces, home paths or personal mail", not bad, str(bad[:3]))
    hype = [(p.name, m.group(0)) for p, t in texts.items() if p.suffix == ".md" for m in re.finditer(HYPE, t, re.I)]
    ok("no superlatives", not hype, str(hype[:3]))
    ok("no app address", not [p for p, t in texts.items() if re.search(r"[\w-]+\.hf\.space", t) and p.suffix in (".csv", ".md", ".json")])

    small = [(p.name, c) for p in data if p.suffix == ".csv" for row in csv.DictReader(p.open(encoding="utf-8"))
             for k, c in row.items() if re.search("apps|sample|alarms|flagged_and_up$", k) and "pct" not in k and c.isdigit() and 0 < int(c) < 10]
    ok("no cell between 1 and 9", not small, str(small[:5]))

    log = json.loads((work / "network_log.json").read_text())
    ok("only allowed hosts were contacted", set(log) <= {"huggingface.co", "api.osv.dev"}, str(log))

    with tempfile.TemporaryDirectory() as a:
        build_tables.main(work, Path(a))
        same = [f.name for f in sorted(Path(a).iterdir()) if f.read_bytes() != (ROOT / "data" / f.name).read_bytes()]
        ok("tables rebuild byte for byte", not same, str(same))
    S = json.loads((ROOT / "data" / "summary.json").read_text())
    ok("sample is at least 5,000 readable apps", S["sample"]["app_file_read"] >= 5000, str(S["sample"]["app_file_read"]))
    half = (S["layer3_applies"]["share_high"] - S["layer3_applies"]["share_low"]) / 2
    ok("half width at most 1.5 points", half <= 1.5, f"{half:.2f}")
    ok("unclear at most 25%", S["unclear"]["share_pct"] <= 25, f"{S['unclear']['share_pct']}")
    with gzip.open(work / "code.jsonl.gz", "rt") as f:
        got = [json.loads(x)["id"] for x in f]
    ok("sample has no duplicates", len(got) == len(set(got)), str(len(got)))

    rules = json.loads((ROOT / "spaces_patch_gap" / "rules.json").read_text())["rules"]
    ok("every rule has an advisory link and a condition", len([r for r in rules if r["scope"] == "main"]) == 25 and all(r["advisory"].startswith("https://github.com/advisories/GHSA") and r["en"] and r["tr"] for r in rules))
    for name, t in ((p.name, t) for p, t in texts.items() if p.name == "README.md"):
        body = re.sub(r"(?s)^---.*?---", "", t)
        first = next(x for x in body.splitlines() if x and not x.startswith(("#", "!", "[", "<")))
        ok(f"{name}: corrected number in the opening line", f"{S['layer3_applies']['of_all_pct']:.1f}%" in first, first[:90])
    raw = f"{S['layer1_version_only']['pct']:.1f}"
    lone = [s for p, t in texts.items() if p.suffix == ".md" for s in re.split(r"(?<=[.!?])\s+|\n\n", re.sub(r"\n(?=[^\n|#-])", " ", t))
            if re.search(rf"%?{re.escape(raw)}%?|%{re.escape(raw.replace('.', ','))}", s) and "|" not in s
            and not re.search(re.escape(f"{S['layer3_applies']['of_all_pct']:.1f}") + "|" + re.escape(f"{S['layer3_applies']['of_all_pct']:.1f}".replace(".", ",")), s)]
    ok("version-only share never stands alone", not lone, str(lone[:1])[:160])
    t = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"], cwd=ROOT, capture_output=True, text=True)
    ok("tests pass", t.returncode == 0, t.stdout.strip().splitlines()[-1])
    digest = hashlib.sha256()
    for root, p in published(roots):
        digest.update(p.relative_to(root).as_posix().encode() + p.read_bytes())
    print("files", sum(1 for _ in published(roots)), "digest", digest.hexdigest()[:16])
    print("RESULT", "PASS" if not fails else f"FAIL {fails}")
    return 1 if fails else 0


if __name__ == "__main__":
    extra = ROOT.parent / "huggingface"
    sys.exit(main(Path(sys.argv[1]), [ROOT] + ([extra] if extra.exists() else [])))
