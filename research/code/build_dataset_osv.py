#!/usr/bin/env python3
"""
build_dataset_osv.py - build the training dataset from the OSV database
(the replacement for build_dataset.py, which reads the PyPA YAML files / a GHSA json).

Input : a folder of OSV records (*.json, one vulnerability each) - see download_osv.py
Output: a .jsonl file, one commit per line, in the SAME format train_model.py already reads:
        {"repo","sha","label","vuln","message","files":[{"path","status","before","after"}]}
        plus extra fields that the training ignores but that you can use for analysis:
        "vulns" (all advisory ids), "published" (earliest advisory date), "evidence",
        "commit_date", "author_date"  -> "published" minus "commit_date" = how early a fix existed
        before it was announced (the lead time the project is about).

How it works
  1. Read every OSV record; keep PyPI ones that are not withdrawn and are not "MAL-" records
     (malicious packages: nothing was "fixed", so they are no examples of a fix).
  2. Collect fix commits per GitHub repo from
       - ranges of type GIT with a "fixed" commit           (evidence "git_range", most reliable)
       - references of type FIX that point to a commit      (evidence "fix_ref")
       - any other reference that points to a commit        (evidence "web_ref", noisier; off with --strict)
       - references of type INTRODUCED are NEVER used (they point to the commit that CREATED the bug)
     The same commit listed by several advisories (PYSEC + GHSA + ...) becomes ONE entry.
  3. For each repo (in parallel threads): fetch at most --max-pos-per-repo fix commits from GitHub, strongest
     evidence first (git_range, then fix_ref, then web_ref; within each, the earliest advisory first), and
     extract the code before/after every fix (label 1). Then take a few random commits from the history
     before the first fix (label 0, "ordinary" = unverified, as in the original pipeline). A known fix of the
     repo is never taken as an ordinary commit (with --strict, fixes known only through a web_ref link are
     not known). Append everything to the output.
  Safe to stop (Ctrl-C) and run again: finished repos are remembered in <out>.done and skipped.

osv_records.py does 1 and 2, and commit_collector.py does 3 for one repo. This file runs them for all the repos
and is the only one that writes the dataset. Inputs and outputs are in research/osv_run/, the same folder run_osv_pipeline.py
uses, wherever the command is run from; --workdir picks another folder:

    python build_dataset_osv.py                         # full run
    python build_dataset_osv.py --log --dump-fixes      # + log file and fix list (as run_osv_pipeline.py)
    python build_dataset_osv.py --dry-run               # statistics only, no git
    python build_dataset_osv.py --workdir ../trial_run  # everything in another folder
"""
from __future__ import annotations

import argparse
import json
import os
import random
import sys
from collections import Counter
from concurrent.futures import Future, ThreadPoolExecutor, as_completed

from commit_collector import collect_commits
from dataset_statistics import format_size, print_build_summary, print_dataset_check, print_osv_statistics
from dataset_types import DatasetRow, FixInfo, MalStats, RepoResult, RepoStats
from my_logger import start_logging
from osv_records import collect_fixes, count_evidence, evidence_rank, primary_id

# research/osv_run: default folder for all inputs and outputs (the same as run_osv_pipeline.py). Found from
# this file's location, so it does not depend on the folder the command is run from
DEFAULT_WORKDIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "osv_run")


def save_repo(repo: str, rows: list[DatasetRow], dataset_path: str, done_path: str) -> None:
    """Add a finished repo's rows to the dataset, then mark the repo as done."""
    # written in one call, so that Ctrl-C can't leave only some of the repo's rows in the file
    lines = "".join(json.dumps(row) + "\n" for row in rows)
    with open(dataset_path, "a", encoding="utf-8") as dataset:
        dataset.write(lines)
    with open(done_path, "a", encoding="utf-8") as done_file:
        done_file.write(repo + "\n")


# --------------------------------------------------------------------------- main
def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--workdir", default=DEFAULT_WORKDIR,
                    help="folder for all inputs and outputs (default: research/osv_run, as in run_osv_pipeline.py)")
    ap.add_argument("--osv-dir", default=None,
                    help="folder with OSV *.json records (default: <workdir>/osv_data/PyPI, from download_osv.py)")
    ap.add_argument("--out", default=None, help="the dataset (default: <workdir>/dataset_osv.jsonl)")
    ap.add_argument("--max-repos", type=int, default=0, help="0 = all repos (default); otherwise process this many")
    ap.add_argument("--offset", type=int, default=0, help="skip the first N repos (e.g. for a disjoint hold-out set)")
    ap.add_argument("--max-pos-per-repo", type=int, default=12,
                    help="at most N fix commits per repo, strongest evidence first (then the earliest advisory)")
    ap.add_argument("--neg-per-pos", type=int, default=2, help="ordinary commits per fix commit")
    ap.add_argument("--depth", type=int, default=120, help="history depth fetched around the first fix")
    ap.add_argument("--threads", type=int, default=8)
    ap.add_argument("--skip", default="tensorflow/tensorflow,pytorch/pytorch", help="comma list of huge repos to skip")
    ap.add_argument("--strict", action="store_true",
                    help="only trust GIT ranges and FIX-type references (drop generic web links to commits)")
    ap.add_argument("--any-ecosystem", action="store_true", help="do not require the record to be a PyPI package")
    ap.add_argument("--seed", type=int, default=1, help="seed of the repo shuffle")
    ap.add_argument("--dump-fixes", nargs="?", const="", default=None, metavar="PATH",
                    help="also write every fix commit found, as {repo: {sha: id}} json; without PATH: "
                         "<workdir>/fixes_osv.json (overwritten on every run)")
    ap.add_argument("--dry-run", action="store_true", help="print statistics and stop (no git, no dataset)")
    ap.add_argument("--log", nargs="?", const="", default=None, metavar="PATH",
                    help="also copy the printed output to a log file; without PATH: <out without .jsonl>.log "
                         "(overwritten on every run)")
    a = ap.parse_args()
    # paths not given on the command line go into the work folder
    a.osv_dir = a.osv_dir or os.path.join(a.workdir, "osv_data", "PyPI")
    a.out = a.out or os.path.join(a.workdir, "dataset_osv.jsonl")
    # "" = the flag was given without a path -> use the default name
    if a.dump_fixes == "":
        a.dump_fixes = os.path.join(a.workdir, "fixes_osv.json")
    if a.log == "":
        a.log = os.path.splitext(a.out)[0] + ".log"
    # the dataset (and the log / fix list, if asked for) are written there, so the folder must exist
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)

    if a.log:
        start_logging(a.log)

    if not os.path.isdir(a.osv_dir):
        sys.exit(f"{a.osv_dir} is not a folder - run download_osv.py first")
    mal: MalStats = {"repos": set(), "commit_repos": set(), "other_repos": set()}
    fixes, st = collect_fixes(a.osv_dir, a.strict, a.any_ecosystem, mal)
    if not fixes:
        sys.exit("no fix commits found in the OSV records (check --osv-dir)")
    print_osv_statistics(st, mal, fixes, count_evidence(fixes))
    if a.dump_fixes:
        with open(a.dump_fixes, "w") as fh:
            json.dump({r: {s: primary_id(d["ids"]) for s, d in v.items()} for r, v in fixes.items()}, fh)
        print("fixes written to", a.dump_fixes)
    if a.dry_run:
        return

    skip = {s.strip().lower() for s in a.skip.split(",") if s.strip()}
    # Goes over keys by default
    repos: list[str] = sorted(r for r in fixes if r not in skip)
    random.Random(a.seed).shuffle(repos)
    repos = repos[a.offset:(a.offset + a.max_repos) if a.max_repos else None]
    done_path = a.out + ".done"
    done: set[str] = set()
    if os.path.exists(done_path):
        with open(done_path, encoding="utf-8") as fh:
            done = {l.strip() for l in fh if l.strip()}
    todo: list[str] = [r for r in repos if r not in done]
    print(f"processing {len(todo)} repos (already done: {len(repos) - len(todo)}) with {a.threads} threads "
          f"-> {a.out}", flush=True)

    # every repo's RepoStats added up, plus "repo_crashed"
    total: RepoStats = Counter()
    # how many repos have finished so far (the n in "[n/len(todo)]")
    n = 0
    # (size in bytes, repo) of the largest temp folder of this run
    biggest: tuple[int, str] = (0, "")
    ex = ThreadPoolExecutor(a.threads)
    try:
        # Future -> repo name
        futs: dict[Future[RepoResult], str] = {}
        for r in todo:
            # strongest evidence first, then the earliest advisory; the first --max-pos-per-repo are fetched
            order: list[tuple[str, FixInfo]] = sorted(
                fixes[r].items(), key=lambda kv: (evidence_rank(kv[1]), kv[1]["published"] or "9999", kv[0]))
            # the fixes to fetch, plus all the repo's fixes so that none of them becomes an ordinary commit
            futs[ex.submit(collect_commits, r, dict(order[:a.max_pos_per_repo]), set(fixes[r]), a.neg_per_pos,
                           a.depth)] = r
        for f in as_completed(futs):
            n += 1
            # removed from futs, so that the rows of finished repos don't stay in memory until the end
            repo = futs.pop(f)
            try:
                rows, got = f.result()
                save_repo(repo, rows, a.out, done_path)
                total.update(got)
                if got["tmp_bytes"] > biggest[0]:
                    biggest = (got["tmp_bytes"], repo)
                print(f"[{n}/{len(todo)}] {repo} +{got['pos']} -{got['neg']}  {format_size(got['tmp_bytes'])}"
                      + (" (repo unavailable)" if got["repo_unavailable"] else ""), flush=True)
            except Exception as e:
                total["repo_crashed"] += 1
                print(f"[{n}/{len(todo)}] {repo} FAILED {str(e)[:100]}", flush=True)
    except KeyboardInterrupt:
        print("\ninterrupted - finished repos are saved; run the same command again to continue", flush=True)
        ex.shutdown(wait=False, cancel_futures=True)
        sys.exit(130)
    ex.shutdown()
    print_build_summary(total, n, biggest[0], biggest[1], a.out)
    if os.path.exists(a.out):
        print_dataset_check(a.out, fixes)
    # cache and model next to the dataset (run_osv_pipeline.py passes --out but not --workdir)
    data_dir = os.path.dirname(os.path.abspath(a.out))
    print(f"next: python train_model.py --data {a.out} --cache {os.path.join(data_dir, 'features_osv.pkl')} "
          f"--out {os.path.join(data_dir, 'model_osv.joblib')}")


if __name__ == "__main__":
    main()
