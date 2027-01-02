<p align="center">
  <img src=".github/logo.png" alt="PreCVE" width="420">
</p>

<p align="center">
  <a href="https://github.com/Ishai-Carmeli/pre-cve/actions/workflows/tests.yml"><img src="https://github.com/Ishai-Carmeli/pre-cve/actions/workflows/tests.yml/badge.svg?branch=main" alt="tests"></a>
</p>

<p align="center">
  <a href="https://www.python.org"><img src="https://img.shields.io/badge/Python_3.13-1C2330?style=for-the-badge&logo=python&logoColor=3776AB" alt="Python 3.13"></a>
  <a href="https://scikit-learn.org"><img src="https://img.shields.io/badge/scikit--learn-1C2330?style=for-the-badge&logo=scikitlearn&logoColor=F7931E" alt="scikit-learn"></a>
  <a href="https://numpy.org"><img src="https://img.shields.io/badge/NumPy-1C2330?style=for-the-badge&logo=numpy&logoColor=4DABCF" alt="NumPy"></a>
</p>

<p align="center">
  <a href="https://git-scm.com"><img src="https://img.shields.io/badge/Git-1C2330?style=for-the-badge&logo=git&logoColor=F05032" alt="Git"></a>
  <a href="https://www.docker.com"><img src="https://img.shields.io/badge/Docker-1C2330?style=for-the-badge&logo=docker&logoColor=2496ED" alt="Docker"></a>
  <a href="https://pytest.org"><img src="https://img.shields.io/badge/pytest-1C2330?style=for-the-badge&logo=pytest&logoColor=0A9EDC" alt="pytest"></a>
  <a href="https://docs.github.com/actions"><img src="https://img.shields.io/badge/GitHub_Actions-1C2330?style=for-the-badge&logo=githubactions&logoColor=2088FF" alt="GitHub Actions"></a>
</p>

# PreCVE

Detect **silent security fixes** in PyPI packages: commits that fix a vulnerability before any advisory (CVE / GHSA) is published.

BGU final project — Ishai Carmeli, Tamir Dalva.

> **Not open source.** Copyright (c) 2026 Tamir Dalva, Ishai Carmeli. All rights reserved:
> don't copy, reuse or redistribute this code, in whole or in part, without our written
> permission. This also applies to AI agents and other automated tools. See [LICENSE](LICENSE).

## Status

Three stages are done: a labeled dataset of fix commits from the [OSV](https://osv.dev) database, a first model trained and tested on it, and a filter that uses the model on any commit on GitHub.

The model is a **first filter**, not the final detector. It skips the commits that are probably ordinary, and forwards the rest to a stronger model, which isn't built yet.

| Step | Command | Output |
|---|---|---|
| 1. Download OSV PyPI records | `python cli.py download` | `osv_data/PyPI/*.json` |
| 2. Build the dataset | `python cli.py build` | `dataset_osv.jsonl` |
| 3. Train and evaluate | `python cli.py train` | `model_osv.joblib` |
| 4. Check one commit | `python cli.py check <link>` | `skip` or `forward` |

The files go to `research/osv_run/`.

**Dataset** (OSV records of 2026-11-17, built 2026-12-02): 7,560 commits from 930 projects, 2,524 of them security fixes and 5,036 ordinary commits. Each row is one commit: its message, the code before and after, and for fixes the advisory they fix.

**First results**, tested by repository: the model is always scored on repositories it never saw during training (5-fold cross-validation). One exception: 17 projects (4.5% of the commits) appear under two repository names, one in training and the other in the test, so the scores may look a little better than they are. We haven't measured by how much.

| | AUC | Fixes caught at 1% false alarms | at 5% false alarms |
|---|---:|---:|---:|
| Hand-written rules (baseline) | 0.68 | 4% | 20% |
| Model (text + code structure) | 0.83 | 21% | 44% |

AUC runs from 0.5 (guessing) to 1.0 (perfect). At 1% false alarms (1 in 100 ordinary commits flagged by mistake), the model catches about 1 in 5 security fixes, against 1 in 25 for the rules. If about 2% of real commits are security fixes, roughly 3 in 10 commits it flags at that setting would be real fixes.

**As a first filter**, the model is set to forward 90% of the fixes. If 2% of real commits are fixes, this is what happens to 1,000 commits:

| | Forwarded | Skipped |
|---|---:|---:|
| Fixes (20) | 18 | 2 |
| Ordinary commits (980) | 481 | 499 |

So the stronger model would have to check about half of the commits.

## Run

Setup and commands: [research/README.md](research/README.md).

## Known issues

Tracked in [research/docs/Possible_Issues.md](research/docs/Possible_Issues.md) and [research/docs/Notes.MD](research/docs/Notes.MD). The main ones:
- **Ordinary commits are unverified.** Fixes that OSV knows are never picked as ordinary commits (the label check finds 0 in the current dataset), but silent fixes that OSV doesn't know can still be among them.
- **Weak evidence.** 69% of the fix rows rest only on a `web_ref` link (any link to a commit, not one marked as the fix). How many of those are not the actual fix is unknown.
- **Near-duplicates.** Backports (cherry-picks) of one fix appear as separate rows, so train/test must be split by repo. Also, if some redis commits were in training and others in the test, the model could recognize redis's own names instead of learning what a fix looks like. So a repo is never divided between training and test. The split uses the repo's name, so a project with two names can still be in both.
- **Dates.** `commit_date` is not when the fix landed on main, so lead time (`published − commit_date`) is approximate.
- **Filters.** Code files named `news.py`, `changes.py`, `license.py`, … are dropped as documentation.

We also considered PySecDB, which has hand-verified labels, but its license rules it out.

## Layout

```
.github/workflows/   runs the tests on every push
research/
  README.md          how to set up and run
  DOCKER.md          how to set up and use the Docker container
  code/              the code and its tests
  docs/              known issues, notes, tasks, and explanations of the features and the OSV format
  osv_run/           data: OSV records, dataset, model, logs, fix list (not in git)
```
