"""
commit_collector.py - collects the commits of one GitHub repo for the dataset: its fixes, and ordinary commits
to compare them with. It doesn't write any file: build_dataset_osv.py saves the rows.

    rows, stats = collect_commits("owner/name", fixes_to_fetch, known_fixes, ordinary_per_fix=2, history_depth=120)

    rows   ->  one DatasetRow for each commit: the fixes (label 1), then the ordinary commits (label 0)
    stats  ->  how many commits were taken, what failed, and the disk space used
"""
from __future__ import annotations

import random
from collections import Counter

from dataset_statistics import folder_size
from dataset_types import DatasetRow, FixInfo, RepoFixes, RepoResult, RepoStats
from git_service import (create_temp_repo, delete_temp_repo, fetch_commit, is_repo_unavailable, list_earlier_commits,
                         read_code_files, read_commit)
from osv_records import primary_id


def build_row(temp_repo: str, sha: str, label: int, repo: str, fix_info: FixInfo | None = None) -> DatasetRow | None:
    """One commit as a dataset row, or None if it can't be used: a merge, no code files, or git can't read it."""
    try:
        commit = read_commit(temp_repo, sha)
        if len(commit["parents"]) != 1:
            return None
        files = read_code_files(temp_repo, sha, commit["parents"][0])
    except Exception:
        return None
    if not files:
        return None
    row: DatasetRow = {
        "repo": repo,
        "sha": sha,
        "label": label,
        "vuln": None,
        "message": commit["message"],
        "files": files,
        # git prints nothing for a date it can't read
        "commit_date": commit["commit_date"] or None,
        "author_date": commit["author_date"] or None,
    }
    if fix_info:
        row["vuln"] = primary_id(fix_info["ids"])
        row["vulns"] = sorted(fix_info["ids"])
        row["published"] = fix_info["published"] or None
        row["evidence"] = sorted(fix_info["evidence"])
    return row


def pick_ordinary_commits(temp_repo: str, repo: str, first_fix: str, known_fixes: set[str], max_count: int,
                          history_depth: int) -> list[DatasetRow]:
    """Random commits from the history before `first_fix`, as rows with label 0. Never one of `known_fixes`."""
    try:
        earlier_commits = list_earlier_commits(temp_repo, first_fix, max_count=history_depth)
    except Exception:
        return []
    # the fix's sha is the seed, so the same repo always gives the same commits
    random.Random(first_fix).shuffle(earlier_commits)
    rows: list[DatasetRow] = []
    for sha in earlier_commits:
        if len(rows) >= max_count:
            break
        if sha in known_fixes:
            continue
        row = build_row(temp_repo, sha, 0, repo)
        if row:
            rows.append(row)
    return rows


def collect_commits(repo: str, fixes_to_fetch: RepoFixes, known_fixes: set[str], ordinary_per_fix: int,
                    history_depth: int) -> RepoResult:
    """Download one repo's fixes and some ordinary commits into a temporary folder, and return them as rows.
    `known_fixes` are all the repo's fixes, including those that aren't fetched: none of them is ever taken as
    an ordinary commit."""
    temp_repo = create_temp_repo(repo)
    stats: RepoStats = Counter()
    fix_rows: list[DatasetRow] = []
    ordinary_rows: list[DatasetRow] = []
    # full shas: two listed shas can point to the same commit
    seen_fixes: set[str] = set()
    try:
        for listed_sha, fix_info in fixes_to_fetch.items():
            try:
                # only the first fix is fetched with real history; every later "fetch --depth" re-cuts the
                # shallow boundary and would remove that history, so the ordinary commits are taken right after it
                fetch_commit(temp_repo, listed_sha, 2 if fix_rows else history_depth)
                sha = read_commit(temp_repo, listed_sha)["sha"]
            except Exception as error:
                stats["fix_fetch_failed"] += 1
                # deleted or private repo: do not try the other fixes
                if not fix_rows and is_repo_unavailable(error):
                    stats["repo_unavailable"] += 1
                    break
                continue
            if sha in seen_fixes:
                continue
            seen_fixes.add(sha)
            row = build_row(temp_repo, sha, 1, repo, fix_info)
            if not row:
                stats["fix_unusable"] += 1
                continue
            fix_rows.append(row)
            if len(fix_rows) == 1:
                ordinary_rows = pick_ordinary_commits(temp_repo, repo, sha, known_fixes | seen_fixes,
                                                      ordinary_per_fix * len(fixes_to_fetch), history_depth)
        # keep the ratio if some fixes could not be used
        ordinary_rows = ordinary_rows[:ordinary_per_fix * len(fix_rows)]
        stats["pos"] = len(fix_rows)
        stats["neg"] = len(ordinary_rows)
    finally:
        # what this repo put on disk, measured just before its folder is deleted
        stats["tmp_bytes"] = folder_size(temp_repo)
        if not delete_temp_repo(temp_repo):
            stats["tmp_not_removed"] += 1
    return fix_rows + ordinary_rows, stats
