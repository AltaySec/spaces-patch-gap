"""Re-check every code range in rules.json against all tagged Gradio releases.

Fetches release trees without file contents (about 10 MB), then only the needed files.
Usage: python scripts/verify_code_ranges.py WORKDIR
"""
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from spaces_patch_gap.verdict import V, flagged, in_code, rules  # noqa: E402

REPO = "https://github.com/gradio-app/gradio"
SHARE = r"[Ss]hare is not supported when you are in Spaces|share=True is not supported on Hugging Face Spaces"


def main(work):
    g = Path(work) / "g.git"

    def git(*a, inp=None):
        return subprocess.run(["git", "-C", str(g), *a], input=inp, capture_output=True, check=True).stdout
    if not g.exists():
        g.mkdir(parents=True)
        git("init", "-q", "--bare")
        git("remote", "add", "origin", REPO)
        git("config", "remote.origin.promisor", "true")
        git("config", "remote.origin.partialclonefilter", "blob:none")
        git("fetch", "-q", "--depth=1", "--filter=blob:none", "--no-tags", "origin", "refs/tags/gradio@*:refs/tags/gradio@*", "refs/tags/v*:refs/tags/v*")
    want = sorted({p for r in rules() if r.get("file") for p in r["file"].split("|")} | {"gradio/blocks.py", "requirements.txt"})
    tree = {}
    for t in git("tag").decode().split():
        v = V(t.replace("gradio@", "").removeprefix("v"))
        if v is None or v < V("3.0"):           # early tags are too sparse to test
            continue
        tree[v] = {ln.split("\t")[1]: ln.split()[2] for ln in git("ls-tree", t, "--", *want).decode().splitlines()}
    oids = sorted({o for d in tree.values() for o in d.values()})
    git("-c", "fetch.negotiationAlgorithm=noop", "fetch", "-q", "--no-tags", "--no-write-fetch-head", "--filter=blob:none", "--stdin", "origin", inp="\n".join(oids).encode())
    text = {o: git("cat-file", "blob", o).decode("utf-8", "replace") for o in oids}
    report, bad = [], 0
    for r in rules():
        if not r.get("regex"):
            continue
        rx, wrong, n = re.compile(r["regex"], re.M), [], 0
        for v, d in sorted(tree.items()):
            if not flagged(r, v) or v.is_prerelease:
                continue
            n += 1
            seen = any(p in d and rx.search(text[d[p]]) for p in r["file"].split("|"))
            if in_code(r["code"], v) != seen and not (r["kind"] == "multipart" and v >= V("5.8.0")):
                wrong.append(str(v))
        for name, start in (r.get("effect_from") or {}).items():      # a second flaw that was added later than the first
            ex = re.compile(r["effect_regex"], re.M)
            for v, d in sorted(tree.items()):
                if not flagged(r, v) or v.is_prerelease or not in_code(r["code"], v):
                    continue
                seen = any(p in d and ex.search(text[d[p]]) for p in r["file"].split("|"))
                if (v >= V(start)) != seen:
                    wrong.append(f"{v} ({name})")
        bad += len(wrong)
        report.append((r["ghsa"], n, wrong))
    n_share = sum(1 for v, d in tree.items() if v >= V("3.1") and not v.is_prerelease)
    miss = [str(v) for v, d in tree.items() if v >= V("3.1") and not v.is_prerelease and not re.search(SHARE, text[d["gradio/blocks.py"]])]
    pins = {str(v): re.findall(r"^python-multipart[^\s#]*", text[d["requirements.txt"]], re.M) for v, d in tree.items() if "requirements.txt" in d and not v.is_prerelease}
    p1 = [v for v, p in pins.items() if V("5.4.0") <= V(v) < V("5.8.0") and p != ["python-multipart==0.0.12"]]
    p2 = [v for v, p in pins.items() if V("5.8.0") <= V(v) <= V("5.22.0") and not (p and V(p[0].split(">=")[-1].split(",")[0]) >= V("0.0.18"))]
    bad += len(miss) + len(p1) + len(p2)
    print(f"releases read: {len(tree)}")
    for gid, n, wrong in report:
        print(f"{gid}  releases in official range: {n:3d}  mismatches: {len(wrong)} {wrong[:8]}")
    print(f"share refused on Spaces: {n_share - len(miss)}/{n_share} {miss[:5]}")
    print(f"python-multipart pin 5.4-5.7: {'ok' if not p1 else p1}; 5.8-5.22 needs 0.0.18: {'ok' if not p2 else p2}")
    print("TOTAL MISMATCHES", bad)
    return bad


if __name__ == "__main__":
    sys.exit(1 if main(sys.argv[1]) else 0)
