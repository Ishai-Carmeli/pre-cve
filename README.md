# PreCVE

Detect **silent security fixes** in PyPI packages: commits that fix a vulnerability before any advisory (CVE / GHSA) is published.

BGU final project — Ishai Carmeli, Tamir Dalva.

## Status

The first stage is done: building a labeled dataset of fix commits from the [OSV](https://osv.dev) database.

| Step | Script | Output |
|---|---|---|
| 1. Download OSV PyPI records | `download_osv.py` | `osv_data/PyPI/*.json` |
| 2. Build the dataset | `build_dataset_osv.py` | `dataset_osv.jsonl` (+ `dataset_osv.log`, `fixes_osv.json` on request) |
| 3. Train | `train_model.py` | not run on the OSV data yet |

All outputs go to `research/osv_run/`, apart from the code.

**Last full run** (OSV records downloaded 2026-11-17):

| | Count |
|---|---:|
| Repos with fix commits | 1,120 (1,118 processed; `tensorflow` and `pytorch` are skipped as too big) |
| Unique fix commits found in OSV | 5,422 |
| Dataset rows, fixes (label 1) | 2,528 |
| Dataset rows, ordinary commits (label 0) | 5,040 |

Each row is one commit: the message, the before/after code of up to 15 changed code files, the commit dates, and for fixes the advisory IDs, `published` date and link evidence (`git_range` / `fix_ref` / `web_ref`).

**Also done:**
- Type hints throughout `build_dataset_osv.py`; data shapes are named in `dataset_types.py`
- Everything printed can also be saved to a log file (`my_logger.py`; turn on with `--log`)
- Dependency versions pinned in `requirements-lock.txt`
- Data kept apart from the code: running the scripts one by one or through `run_osv_pipeline.py` produces the same files in `research/osv_run/`
- Temporary git folders are deleted after each repo (on Windows they used to stay in `%TEMP%`: ~98 GB after a few runs)
- `check_labels.py` checks a built dataset: ordinary rows that are known fixes, and the evidence behind the fix rows
- Dataset fixes, in the code but not rebuilt yet: fix commits are taken strongest evidence first, and a known fix is never taken as an ordinary commit

## Run

Setup and commands: [research/README.md](research/README.md).

## Known issues

Tracked in `research/code/Notes.MD`. The main ones:
- **Ordinary commits are unverified.** Fixes that OSV knows are no longer picked as ordinary commits (the last full run, built before that fix, had 25 such rows, 3 of which training saw as ordinary), but silent fixes that OSV doesn't know can still be among them.
- **Weak evidence.** 72% of the fix rows of the last full run rest only on a `web_ref` link (any link to a commit, not one marked as the fix). How many of those are not the actual fix is unknown.
- **Near-duplicates.** Backports (cherry-picks) of one fix appear as separate rows, so train/test must be split by repo.
- **Dates.** `commit_date` is not when the fix landed on main, so lead time (`published − commit_date`) is approximate.
- **Filters.** Code files named `news.py`, `changes.py`, `license.py`, … are dropped as documentation.

Open question: whether to train on this dataset or on PySecDB (hand-verified labels).

## Layout

```
research/
  README.md          how to set up and run
  code/              scripts, notes (Notes.MD)
  osv_run/           data: OSV records, dataset, log, fix list (not in git)
  claude-context/    PRD draft and background research
  Tasks.md           current tasks
```
