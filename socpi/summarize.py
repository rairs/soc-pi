"""Merge raw.jsonl files from several runs and rebuild summary, macros, tables, figure.
python -m socpi.summarize --raw parts/*/raw.jsonl --out results
"""
import argparse, json, os
from collections import defaultdict
from .evaluate import summarize

if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--raw", nargs="+"); ap.add_argument("--out", default="results")
    a = ap.parse_args(); os.makedirs(a.out, exist_ok=True)
    agg = defaultdict(lambda: defaultdict(list)); models, levels = [], set()
    seen = set()
    with open(os.path.join(a.out, "raw.jsonl"), "w") as out:
        for p in a.raw:
            for line in open(p):
                r = json.loads(line)
                key = (r["model"], r["level"], r["id"])
                if key in seen: continue
                seen.add(key); out.write(line)
                agg[(r["model"], r["level"])]["all"].append(r); levels.add(r["level"])
                if r["model"] not in models: models.append(r["model"])
    summarize(agg, models, sorted(levels), a.out)
