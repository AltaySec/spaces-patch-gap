"""Step 3: draw the random sample and read repository files (app file, local modules, requirements.txt).

Only huggingface.co repository files are read. No request is ever sent to a running app.
Usage: python scripts/fetch_sample.py WORKDIR [--size 6000] [--seed 20261227]
"""
import argparse
import gzip
import json
import random
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import quote

import duckdb
from net import Door

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from spaces_patch_gap.features import local_imports  # noqa: E402
from spaces_patch_gap.verdict import V, flagged, rules  # noqa: E402

UP = ("RUNNING", "RUNNING_BUILDING", "RUNNING_APP_STARTING", "APP_STARTING", "BUILDING", "SLEEPING")
MAX_MODULES, MAX_BYTES = 10, 600_000


def main():
    p = argparse.ArgumentParser()
    p.add_argument("work", type=Path)
    p.add_argument("--size", type=int, default=6000)
    p.add_argument("--seed", type=int, default=20261227)
    a = p.parse_args()
    w = a.work
    c = duckdb.connect()
    c.execute("SET threads=2")
    c.execute(f"""CREATE TABLE st AS SELECT DISTINCT ON (id) json[1]::VARCHAR id, json[3]::VARCHAR stage, json[5]::VARCHAR head, json[6]::VARCHAR run
                  FROM (SELECT from_json(line, '["VARCHAR"]') json FROM read_csv('{w}/status.jsonl', columns={{'line':'VARCHAR'}}, delim='\x01', quote='', escape='', header=false)) t(json)""")
    rows = c.execute(f"SELECT f.id, f.sdk_version, f.app_file, st.stage, coalesce(st.run, st.head, f.sha) rev, f.sha FROM '{w}/frame.parquet' f JOIN st USING (id) ORDER BY f.id").fetchall()
    main_rules = [r for r in rules() if r["scope"] == "main"]
    bad = {s for s in {r[1] for r in rows if r[1]} if V(s) and any(flagged(r, V(s)) for r in main_rules)}
    pool = [r for r in rows if r[1] in bad and r[3] in UP]
    pick = sorted(random.Random(a.seed).sample(range(len(pool)), min(a.size, len(pool))))
    sample = [pool[i] for i in pick]
    print("eligible", len(pool), "sample", len(sample), flush=True)

    sib = w / "siblings.json"
    if not sib.exists():
        rev = (w / "revision.txt").read_text().strip()
        c.execute("INSTALL httpfs; LOAD httpfs")
        c.execute("CREATE TABLE pick(id VARCHAR)")
        c.executemany("INSERT INTO pick VALUES (?)", [(r[0],) for r in sample])
        got = c.execute(f"""SELECT id, list_filter(list_transform(siblings, lambda x: x.rfilename), lambda x: x LIKE '%.py' OR x = 'requirements.txt')
            FROM 'https://huggingface.co/datasets/cfahlgren1/hub-stats/resolve/{rev}/spaces.parquet' WHERE sdk='gradio' AND id IN (SELECT id FROM pick)""").fetchall()
        sib.write_text(json.dumps(dict(got)))
    siblings = json.loads(sib.read_text())

    out = w / "code.jsonl.gz"
    done = set()
    if out.exists():
        with gzip.open(out, "rt") as f:
            try:
                for line in f:
                    done.add(json.loads(line)["id"])
            except EOFError:
                pass
    door, lock = Door(w, pause=0.25), threading.Lock()      # at most four requests a second in total

    def one(row):
        sid, ver, app, stage, rev, _ = row
        names = siblings.get(sid) or []
        py = {x for x in names if x.endswith(".py")}
        app = (app or "app.py").removeprefix("./").lstrip("/") or "app.py"
        files, status, queue, req = {}, {}, [app], ""

        def read(name):
            r = door.call("GET", f"https://huggingface.co/spaces/{quote(sid)}/raw/{rev}/{quote(name)}")
            status[name] = r.status_code if r is not None else None
            return r.content[:MAX_BYTES].decode("utf-8", "replace") if r is not None and r.status_code == 200 else None
        while queue and len(files) <= MAX_MODULES:
            name = queue.pop(0)
            if name in status:
                continue
            text = read(name)
            if text is None:
                continue
            files[name] = text
            queue += [m for m in local_imports(text, name, py) if m not in status]
        if "requirements.txt" in names:
            req = read("requirements.txt") or ""
        with lock, gzip.open(out, "at") as f:
            f.write(json.dumps(dict(id=sid, version=ver, stage=stage, app=app, files=files, requirements=req, status=status, cut=bool(queue))) + "\n")
            done.add(sid)
            if len(done) % 250 == 0:
                print(len(done), dict(door.count), flush=True)
        if len(done) % 100 == 0:
            door.save()

    with ThreadPoolExecutor(4) as pool_:
        list(pool_.map(one, [r for r in sample if r[0] not in done]))
    door.save()
    print("done", dict(door.count))


if __name__ == "__main__":
    main()
