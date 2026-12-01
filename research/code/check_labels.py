"""
check_labels.py - how many "ordinary" rows (label 0) of a dataset are really known fix commits, and how
strong the evidence behind the fix rows (label 1) is.

    python check_labels.py                               # research/osv_run/
    python check_labels.py --workdir ../osv_run_fixed    # another work folder

Needs <workdir>/fixes_osv.json (python build_dataset_osv.py --dry-run --dump-fixes) and
<workdir>/dataset_osv.jsonl. Only reads them.
"""
from __future__ import annotations

import argparse
import json
import os
from collections import Counter

from build_dataset_osv import EVIDENCE_ORDER
from dataset_types import DatasetRow, EvidenceCounts, FixList

# research/osv_run: default work folder (the same as the other scripts). Found from this file's location,
# so it does not depend on the folder the command is run from
DEFAULT_WORKDIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "osv_run")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--workdir", default=DEFAULT_WORKDIR,
                    help="folder with fixes_osv.json and dataset_osv.jsonl (default: research/osv_run)")
    a = ap.parse_args()

    with open(os.path.join(a.workdir, "fixes_osv.json"), encoding="utf-8") as fh:
        fixes: FixList = json.load(fh)
    # every known fix sha, in any repo
    all_fixes = {sha for shas in fixes.values() for sha in shas}

    # every sha in the dataset (train_model.py keeps one row per sha: the first one in the file)
    seen: set[str] = set()
    # number of label-1 rows
    n_pos = 0
    # (repo, sha) of the label-1 rows
    pos: set[tuple[str, str]] = set()
    # label-1 rows by their strongest evidence
    evidence: EvidenceCounts = Counter()
    # (repo, sha) of the label-0 rows, one entry per row
    neg: list[tuple[str, str]] = []
    with open(os.path.join(a.workdir, "dataset_osv.jsonl"), encoding="utf-8") as fh:
        for line in fh:
            r: DatasetRow = json.loads(line)
            seen.add(r["sha"])
            if r["label"] == 1:
                n_pos += 1
                pos.add((r["repo"], r["sha"]))
                # strongest evidence of this fix: the lowest position in EVIDENCE_ORDER
                best = min((EVIDENCE_ORDER.index(e) for e in r.get("evidence", [])),
                           default=len(EVIDENCE_ORDER) - 1)
                evidence[EVIDENCE_ORDER[best]] += 1
            else:
                neg.append((r["repo"], r["sha"]))

    # label-0 rows that are a known fix of their own repo and also appear as a label-1 row
    also_pos = 0
    # label-0 rows that are a known fix of their own repo and never appear as a label-1 row
    only_neg = 0
    # label-0 rows that are a known fix of a different repo (e.g. a fork that shares the history)
    other_repo = 0
    for repo, sha in neg:
        if sha in fixes.get(repo, {}):
            if (repo, sha) in pos:
                also_pos += 1
            else:
                only_neg += 1
        elif sha in all_fixes:
            other_repo += 1

    print(f"dataset rows         : {n_pos + len(neg)} ({n_pos} label 1, {len(neg)} label 0)")
    print(f"unique commits       : {len(seen)}   (train_model.py's first count line should show the same number)")
    print("label-0 rows that are known fixes:")
    print(f"  also a label-1 row : {also_pos}   (train_model.py keeps the label-1 row: it is written first)")
    print(f"  only label 0       : {only_neg}   (train_model.py learns these fixes as ordinary commits)")
    print(f"  fix of another repo: {other_repo}")
    print("label-1 rows by strongest evidence:")
    for ev in EVIDENCE_ORDER:
        print(f"  {ev:<19}: {evidence[ev]}   ({evidence[ev] / max(1, n_pos):.0%})")


if __name__ == "__main__":
    main()
