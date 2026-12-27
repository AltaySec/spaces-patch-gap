"""Step 4: turn local working files into aggregate tables. No app, user or organisation name is written.

Usage: python scripts/build_tables.py WORKDIR OUTDIR
"""
import collections
import csv
import datetime as dt
import gzip
import json
import math
import sys
from pathlib import Path

import duckdb

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from fetch_sample import UP  # noqa: E402
from spaces_patch_gap.features import read_code  # noqa: E402
from spaces_patch_gap.verdict import APPLIES, NOT, UNCLEAR, V, check, flagged, has_effect, in_code, overall, rules  # noqa: E402

MIN_CELL = 10
PAPER = ["CVE-2023-6572", "CVE-2024-1540", "CVE-2024-1728", "CVE-2024-39236", "CVE-2024-47867"]
FILE_READ = "file read"


def wilson(k, n, z=1.959964):
    if n == 0:
        return (0.0, 0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c, h = (p + z * z / (2 * n)) / d, z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return p, max(0.0, c - h), min(1.0, c + h)


def pct(x):
    return round(100 * x, 2)


def wilson_row(k, n):
    return dict(zip(("pct", "low", "high"), map(pct, wilson(k, n))))


def write(path, header, rows):
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(header)
        w.writerows(rows)


def load_sample(work):
    seen = {}
    with gzip.open(work / "code.jsonl.gz", "rt") as f:
        for line in f:
            d = json.loads(line)
            seen[d["id"]] = d
    return [seen[k] for k in sorted(seen)]


def always_false(r, v):
    """Reasons that need no app code: true for every Space on this version."""
    if r["kind"] == "package":
        return "not_in_package"
    if r["kind"] == "os":
        return "other_operating_system"
    if r["kind"] == "spaces":
        return "disabled_on_spaces"
    if r["kind"] == "local":
        return "local_or_share_only"
    if r["code"] and not in_code(r["code"], v) and not (r.get("legacy") and v < V(r["legacy"]["code"][1])):
        return "code_absent"
    return None


def main(work, out):
    out.mkdir(parents=True, exist_ok=True)
    c = duckdb.connect()
    c.execute("SET threads=2")
    stage = {}
    with (work / "status.jsonl").open() as f:
        for line in f:
            x = json.loads(line)
            stage[x[0]] = x[2]
    frame = c.execute(f"SELECT id, sdk_version, likes, created, modified FROM '{work}/frame.parquet' ORDER BY id").fetchall()
    M = [r for r in rules() if r["scope"] == "main"]
    X = [r for r in rules() if r["scope"] != "main"]
    flags = {}

    def fl(ver):
        if ver not in flags:
            v = V(ver) if ver else None
            flags[ver] = None if v is None else [r for r in M if flagged(r, v)]
        return flags[ver]

    apps, no_version, no_status = [], 0, 0
    for sid, ver, likes, created, modified in frame:
        if fl(ver) is None:
            no_version += 1
            continue
        if sid not in stage:
            no_status += 1
        apps.append((sid, ver, likes or 0, created, modified, stage.get(sid)))
    N = len(apps)
    k1 = [a for a in apps if fl(a[1])]
    k2 = [a for a in k1 if a[5] in UP]
    up_all = [a for a in apps if a[5] in UP]
    info = {a[0]: a for a in apps}

    # ---- sample verdicts
    sample, readable = [], 0
    for d in load_sample(work):
        a = info[d["id"]]
        ok = d["status"].get(d["app"]) == 200
        readable += ok
        f = read_code(d["files"])
        res = check(d["version"], f, scope="all", built=a[4].date(), requirements=d["requirements"], host="spaces")
        sample.append(dict(app=a, ok=ok, f=f, req=d["requirements"], ver=V(d["version"]), text="".join(d["files"].get(d["app"], "").split()), res=[x for x in res if x[0]["scope"] == "main"], extra=[x for x in res if x[0]["scope"] != "main"]))
    for s in sample:
        s["v"] = overall(s["res"])
        s["read"] = any(x[1] == APPLIES and has_effect(x[0], s["ver"], FILE_READ) for x in s["res"])
        s["v2"] = overall(s["res"] + s["extra"])
    n = len(sample)
    cnt = collections.Counter(s["v"] for s in sample)

    def est(k, base=None, m=None):
        base, m = len(k2) if base is None else base, n if m is None else m
        p, lo, hi = wilson(k, m)
        return dict(sample=k, of=m, share_pct=pct(p), share_low=pct(lo), share_high=pct(hi),
                    apps=round(p * base), apps_low=round(lo * base), apps_high=round(hi * base),
                    of_all_pct=pct(p * base / N), of_all_low=pct(lo * base / N), of_all_high=pct(hi * base / N))

    low, high = est(cnt[APPLIES]), est(cnt[APPLIES] + cnt[UNCLEAR])
    S = dict(snapshot=dict(hub_stats_revision=(work / "revision.txt").read_text().strip(), status_read=json.loads((work / "status_dates.json").read_text())),
             population=dict(gradio_spaces=len(frame), with_version=N, without_version=no_version, status_missing=no_status),
             layer1_version_only=dict(apps=len(k1), pct=pct(len(k1) / N)),
             layer2_up=dict(apps=len(k2), pct=pct(len(k2) / N), all_up=len(up_all), flagged_share_of_up=pct(len(k2) / len(up_all))),
             sample=dict(size=n, app_file_read=readable, uses_gradio=sum(s["f"].uses_gradio for s in sample), with_login=sum(s["f"].auth for s in sample)),
             layer3_applies=low, layer3_applies_or_unclear=high, unclear=est(cnt[UNCLEAR]), does_not_apply=est(cnt[NOT]),
             running_only=dict(flagged_apps=sum(a[5] == "RUNNING" for a in k1), sample=sum(s["app"][5] == "RUNNING" for s in sample),
                               applies=wilson_row(sum(s["v"] == APPLIES and s["app"][5] == "RUNNING" for s in sample), sum(s["app"][5] == "RUNNING" for s in sample))),
             file_read_applies=est(sum(s["read"] for s in sample)),
             with_moderate_file_read_advisory=est(sum(s["v2"] == APPLIES for s in sample)),
             ratio_version_only_to_applies=round(len(k1) / low["apps"], 1), ratio_range=[round(len(k1) / high["apps"], 1), round(len(k1) / low["apps_low"], 1)])

    # ---- alarms: one app times one advisory
    total = collections.Counter()
    for a in k1:
        v = V(a[1])
        for r in fl(a[1]):
            total["all"] += 1
            total[always_false(r, v) or "depends_on_app"] += 1
    S["alarms"] = dict(all=total["all"], never_true_on_spaces=total["all"] - total["depends_on_app"],
                       never_true_pct=pct(1 - total["depends_on_app"] / total["all"]))
    for s in sample:                         # alarms: only what the README version triggers
        s["alarms"] = [x for x in s["res"] if flagged(x[0], V(s["app"][1]))]
    al = collections.Counter((v, why) for s in sample for _, v, why in s["alarms"])
    na = sum(al.values())
    S["alarms_on_up_apps_sample"] = dict(alarms=na, **{k: pct(sum(q for (v, _), q in al.items() if v == k) / na) for k in (APPLIES, UNCLEAR, NOT)})
    small = sum(q for q in al.values() if q < MIN_CELL)
    rows = [[v, w, q, pct(q / na)] for (v, w), q in sorted(al.items(), key=lambda x: (-x[1], x[0])) if q >= MIN_CELL]
    if small:
        rows.append(["mixed", "other_small_groups", small if small >= MIN_CELL else "<10", pct(small / na)])
    write(out / "alarm_reasons.csv", ["verdict", "reason", "alarms_in_sample", "pct_of_alarms"], rows)
    write(out / "alarm_reasons_all_apps.csv", ["reason", "alarms", "pct_of_alarms"],
          [[k, q, pct(q / total["all"])] for k, q in total.most_common() if k != "all"])

    # ---- by advisory
    f1, f2 = collections.Counter(r["ghsa"] for a in k1 for r in fl(a[1])), collections.Counter(r["ghsa"] for a in k2 for r in fl(a[1]))
    sv = collections.Counter((r["ghsa"], v) for s in sample for r, v, _ in s["alarms"])

    def cell(q):
        return q if q == 0 or q >= MIN_CELL else "<10"
    rows = []
    for r in M:
        g = r["ghsa"]
        m = sum(sv[g, k] for k in (APPLIES, UNCLEAR, NOT))
        p, lo, hi = wilson(sv[g, APPLIES], m)
        masked = 0 < sv[g, APPLIES] < MIN_CELL or m < 50
        rows.append([g, r["cve"], r["severity"], r["kind"], f1[g], pct(f1[g] / N), cell(f2[g]), cell(m), cell(sv[g, APPLIES]), cell(sv[g, UNCLEAR]),
                     "" if masked else pct(p), "" if masked else pct(lo), "" if masked else pct(hi), "" if masked else round(p * f2[g]), r["en"], r["advisory"]])
    write(out / "by_advisory.csv", ["ghsa", "cve", "severity", "condition_kind", "flagged_apps", "flagged_pct_of_all", "flagged_and_up", "sampled", "sample_applies", "sample_unclear",
                                    "applies_pct", "applies_low", "applies_high", "estimated_apps", "condition", "advisory"], rows)
    S["advisories"] = dict(total=len(M), can_never_apply_on_spaces=sum(r["kind"] in ("package", "os", "spaces", "local") for r in M))

    # ---- by status
    st = collections.Counter(a[5] or "UNKNOWN" for a in k1)
    allst = collections.Counter(a[5] or "UNKNOWN" for a in apps)
    big = [k for k, q in allst.most_common() if q >= 100 and st[k] >= MIN_CELL]
    rows = [[k, allst[k], pct(allst[k] / N), st[k], "yes" if k in UP else "no"] for k in big]
    rest = [k for k in allst if k not in big]
    if sum(allst[k] for k in rest) >= MIN_CELL:
        rows.append(["OTHER", sum(allst[k] for k in rest), pct(sum(allst[k] for k in rest) / N), sum(st[k] for k in rest), "mixed"])
    write(out / "by_status.csv", ["status", "apps", "pct", "flagged_apps", "counted_as_up"], rows)

    # ---- by group
    def groups(name, key, order):
        A = {g: [0, 0, 0] for g in order}
        T = {g: collections.Counter() for g in order}
        for a in apps:
            g = key(a)
            A[g][0] += 1
            A[g][1] += bool(fl(a[1]))
            A[g][2] += bool(fl(a[1])) and a[5] in UP
        for s in sample:
            T[key(s["app"])][s["v"]] += 1
        rows = []
        for g in order:
            tot, fg, up = A[g]
            m = sum(T[g].values())
            if tot < MIN_CELL:
                continue
            p, lo, hi = wilson(T[g][APPLIES], m)
            _, _, hi2 = wilson(T[g][APPLIES] + T[g][UNCLEAR], m)
            show = m >= 100 and T[g][APPLIES] >= MIN_CELL
            q = wilson(T[g][UNCLEAR], m)[0]
            rows.append([g, tot, cell(fg), pct(fg / tot), cell(up), pct(up / tot), cell(m)] +
                        ([pct(p * up / tot), pct(lo * up / tot), pct(hi * up / tot)] if show else ["", "", ""]) +
                        ([pct(q * up / tot)] if m >= 100 and T[g][UNCLEAR] >= MIN_CELL else [""]) + ([pct(hi2 * up / tot)] if m >= 100 else [""]))
        if name == "version_line":          # cross-check: same estimate, weighted by the full count of each line
            S["cross_check_weighted_by_release"] = {"of_all_pct": pct(sum(A[g][2] * T[g][APPLIES] / sum(T[g].values()) for g in order if sum(T[g].values())) / N)}
        write(out / f"by_{name}.csv", [name, "apps", "flagged_apps", "flagged_pct", "flagged_and_up", "flagged_and_up_pct", "sampled",
                                       "applies_pct_of_group", "applies_low", "applies_high", "unclear_pct_of_group", "applies_or_unclear_high"], rows)
        return rows

    def like(a):
        x = a[2]
        return "0" if x == 0 else "1-9" if x < 10 else "10-99" if x < 100 else "100-999" if x < 1000 else "1000+"
    groups("likes", like, ["0", "1-9", "10-99", "100-999", "1000+"])
    groups("year", lambda a: str(a[3].year), [str(y) for y in range(2021, 2027)])

    def line(a):
        v = V(a[1])
        return ("2 and earlier" if v < V("3.0") else "3.0-3.3.0" if v < V("3.3.1") else "3.3.1-3.50" if v < V("4.0") else "4.0-4.36.0" if v < V("4.36.1") else "4.36.1-4.44" if v < V("5.0")
                else "5.0-5.7" if v < V("5.8") else "5.8-5.50" if v < V("6.0") else "6.0-6.15" if v < V("6.16") else "6.16-6.26" if v < V("6.27") else "6.27-6.31" if v < V("6.32") else "6.32 and later")
    L = ["2 and earlier", "3.0-3.3.0", "3.3.1-3.50", "4.0-4.36.0", "4.36.1-4.44", "5.0-5.7", "5.8-5.50", "6.0-6.15", "6.16-6.26", "6.27-6.31", "6.32 and later"]
    groups("version_line", line, L)

    vt, vu = collections.Counter(a[1] for a in apps), collections.Counter(a[1] for a in up_all)
    keep = sorted((q for q in vt if vt[q] >= MIN_CELL and (vu[q] == 0 or vu[q] >= MIN_CELL)), key=lambda q: (V(q), q))
    rest = [q for q in vt if q not in set(keep)]
    write(out / "by_version.csv", ["gradio_version", "apps", "apps_up", "advisories_flagged"],
          [[q, vt[q], vu[q], len(fl(q))] for q in keep] + [["other versions", sum(vt[q] for q in rest), sum(vu[q] for q in rest), ""]])
    S["versions"] = dict(distinct=len(vt), top3_share_pct=pct(sum(q for _, q in vt.most_common(3)) / N))

    month = [a for a in apps if (a[3].year, a[3].month) == (2026, 12)]
    S["created_in_december_2026"] = dict(apps=len(month), flagged=sum(bool(fl(a[1])) for a in month), flagged_pct=pct(sum(bool(fl(a[1])) for a in month) / max(1, len(month))),
                                         flagged_and_up=sum(bool(fl(a[1])) and a[5] in UP for a in month))

    # ---- the five CVEs counted in arXiv 2606.30373 section 6.3
    five = {}
    for cve in PAPER:
        r = next((r for r in M if r["cve"] == cve), None)
        five[cve] = dict(in_table=bool(r), flagged=f1[r["ghsa"]] if r else None, applies_in_sample=cell(sv[r["ghsa"], APPLIES]) if r else None)
    S["arxiv_2606_30373_cves"] = five

    S["effects"] = {k: est(sum(any(x[1] == APPLIES and has_effect(x[0], s["ver"], k) for x in s["res"]) for s in sample)) for k in ("file read", "outgoing request", "denial of service")}

    # ---- who the "clearly applies" apps are: asleep, untouched for years, copies of one another
    hit = [s for s in sample if s["v"] == APPLIES]
    day = dt.date.fromisoformat(S["snapshot"]["status_read"]["start"])
    idle = sorted((day - s["app"][4].date()).days for s in hit)
    every = sorted((day - s["app"][4].date()).days for s in sample)
    S["applies_profile"] = dict(sample=len(hit), asleep=wilson_row(sum(s["app"][5] == "SLEEPING" for s in hit), len(hit)),
                                unchanged_1_year=wilson_row(sum(x > 365 for x in idle), len(idle)), unchanged_2_years=wilson_row(sum(x > 730 for x in idle), len(idle)),
                                median_days_since_last_change=idle[len(idle) // 2] if idle else None,
                                whole_sample=dict(unchanged_2_years_pct=pct(sum(x > 730 for x in every) / len(every)), median_days_since_last_change=every[len(every) // 2]),
                                distinct_app_files=len({s["text"] for s in hit}))
    run = est(sum(s["v"] == APPLIES and s["app"][5] == "RUNNING" for s in sample))
    S["running_only"]["applies_of_all"] = dict(apps=run["apps"], apps_low=run["apps_low"], apps_high=run["apps_high"], of_all_pct=run["of_all_pct"], of_all_low=run["of_all_low"], of_all_high=run["of_all_high"])
    (out / "summary.json").write_text(json.dumps(S, indent=1) + "\n")
    return S


if __name__ == "__main__":
    print(json.dumps(main(Path(sys.argv[1]), Path(sys.argv[2])), indent=1))
