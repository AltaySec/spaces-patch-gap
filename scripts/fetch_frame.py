"""Steps 1 and 2: advisory data, the list of Gradio Spaces, and their public status field.

Usage: python scripts/fetch_frame.py WORKDIR [--revision SHA]
"""
import argparse
import datetime as dt
import json
from pathlib import Path

import duckdb
from net import Door

COLUMNS = """id, json_extract_string(cardData,'$.sdk_version') AS sdk_version,
 json_extract_string(cardData,'$.app_file') AS app_file, likes, createdAt AS created, lastModified AS modified, sha"""


def main():
    p = argparse.ArgumentParser()
    p.add_argument("work", type=Path)
    p.add_argument("--revision", help="commit of cfahlgren1/hub-stats (default: latest)")
    a = p.parse_args()
    a.work.mkdir(parents=True, exist_ok=True)
    door = Door(a.work, pause=3.0)

    osv = a.work / "osv_gradio.json"
    if not osv.exists():
        r = door.call("POST", "https://api.osv.dev/v1/query", json={"package": {"name": "gradio", "ecosystem": "PyPI"}})
        osv.write_text(r.text)

    frame = a.work / "frame.parquet"
    if not frame.exists():
        rev = a.revision or door.call("GET", "https://huggingface.co/api/datasets/cfahlgren1/hub-stats").json()["sha"]
        (a.work / "revision.txt").write_text(rev)
        url = f"https://huggingface.co/datasets/cfahlgren1/hub-stats/resolve/{rev}/spaces.parquet"
        c = duckdb.connect()
        c.execute("INSTALL httpfs; LOAD httpfs; SET threads=2")
        c.execute(f"COPY (SELECT {COLUMNS} FROM '{url}' WHERE sdk='gradio' ORDER BY id) TO '{frame}' (FORMAT parquet, COMPRESSION zstd)")

    out, cur, dates = a.work / "status.jsonl", a.work / "status.cursor", a.work / "status_dates.json"
    if not dates.exists():
        dates.write_text(json.dumps({"start": dt.date.today().isoformat()}))
    url = cur.read_text() if cur.exists() else "https://huggingface.co/api/spaces?filter=gradio&limit=1000&expand=runtime&expand=sdk&expand=sha"
    with out.open("a") as f:
        while url != "DONE":
            r = door.call("GET", url)
            r.raise_for_status()
            for x in r.json():
                rt = x.get("runtime") or {}
                f.write(json.dumps([x["id"], x.get("sdk"), rt.get("stage"), (rt.get("hardware") or {}).get("current"), x.get("sha"), rt.get("sha")]) + "\n")
            f.flush()
            url = (r.links.get("next") or {}).get("url") or "DONE"
            cur.write_text(url)
            if url == "DONE":
                dates.write_text(json.dumps({**json.loads(dates.read_text()), "end": dt.date.today().isoformat()}))
            door.save()
    door.save()


if __name__ == "__main__":
    main()
