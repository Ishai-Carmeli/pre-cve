"""
dataset_statistics.py - prints the statistics of a dataset build. It only measures and prints: nothing here
changes the dataset.

    print_osv_statistics(...)  ->  the first part of dataset_osv.log: what was found in the OSV records
    print_build_summary(...)   ->  the last part: how many commits were taken, what failed, and the disk space used
    print_dataset_check(...)   ->  after that: whether the labels of the finished dataset can be trusted
"""
from __future__ import annotations

import json
import os
import tempfile
from collections import Counter

from dataset_types import EVIDENCE_ORDER, DatasetRow, EvidenceCounts, Fixes, MalStats, OsvStats, RepoStats


def folder_size(path: str) -> int:
    """Total size in bytes of all the files under `path`."""
    size = 0
    for root, _, files in os.walk(path):
        for name in files:
            # a file that cannot be read is left out of the total
            try:
                size += os.path.getsize(os.path.join(root, name))
            except OSError:
                pass
    return size


def format_size(size_in_bytes: int) -> str:
    """A size in bytes as text: "38 MB", or "1.3 GB" once it would show 1000 MB or more, so it never shows
    "1024 MB" (1 MB = 1024 * 1024 bytes, as Windows counts)."""
    megabytes = size_in_bytes / 1024 ** 2
    return f"{size_in_bytes / 1024 ** 3:.1f} GB" if round(megabytes) >= 1000 else f"{megabytes:.0f} MB"


def print_osv_statistics(stats: OsvStats, malware: MalStats, fixes: Fixes, evidence_counts: EvidenceCounts) -> None:
    """What was found in the OSV records: how many were skipped and why, and how many fix commits they gave."""
    live_records = stats["records"] - stats["withdrawn_skipped"]
    malware_share = stats["mal_skipped"] / max(1, live_records)
    repos_in_both = malware["repos"] & malware["other_repos"]
    records_by_prefix = {key.removeprefix("prefix_"): count for key, count in sorted(stats.items())
                         if key.startswith("prefix_")}
    fix_commits = sum(len(repo_fixes) for repo_fixes in fixes.values())

    print("OSV records read            :", stats["records"])
    print("  withdrawn (skipped)       :", stats["withdrawn_skipped"])
    print("  MAL malicious (skipped)   :", stats["mal_skipped"],
          f"({malware_share:.1%} of the {live_records} live records)")
    print("      mentioning a repo     :", stats["mal_with_repo"], f"({len(malware['repos'])} distinct GitHub repos)")
    print("      with a commit link    :", stats["mal_with_commit_link"], f"({len(malware['commit_repos'])} repos)"
          " - would have been taken as fixes without the MAL filter")
    print("      repos also in non-MAL :", len(repos_in_both), "(repos that MAL and a real advisory both mention)")
    print("  not PyPI (skipped)        :", stats["non_pypi_skipped"])
    print("  with a fix-commit link    :", stats["records_with_commit"])
    print("  without any commit link   :", stats["records_without_commit"], "(cannot be used)")
    print("INTRODUCED links ignored    :", stats["introduced_ref_skipped"])
    print("records by id prefix        :", records_by_prefix)
    print("short shas merged / dropped :", stats["short_sha_merged"], "/", stats["short_sha_dropped"])
    print(f"=> {len(fixes)} repos, {fix_commits} unique fix commits   (evidence: {dict(evidence_counts)})")


def print_build_summary(total: RepoStats, finished_repos: int, largest_size: int, largest_repo: str,
                        dataset_path: str) -> None:
    """The totals of one run. `total` is every repo's RepoStats added up, plus "repo_crashed"; `largest_size`
    and `largest_repo` are the repo that took the most disk space."""
    # repos whose size is known: a crashed repo returns no RepoStats
    measured_repos = max(1, finished_repos - total["repo_crashed"])
    average_size = total["tmp_bytes"] // measured_repos
    dataset_size = format_size(os.path.getsize(dataset_path)) if os.path.exists(dataset_path) else "not written"

    print(f"\ndone. this run: {total['pos']} fix commits (label 1), {total['neg']} ordinary commits (label 0)")
    print(f"      fix commits that could not be fetched: {total['fix_fetch_failed']}, "
          f"unusable (no code files/merge): {total['fix_unusable']}, "
          f"repos gone/private: {total['repo_unavailable']}, crashed: {total['repo_crashed']}")
    print(f"      temp folders that could not be deleted: {total['tmp_not_removed']} (in {tempfile.gettempdir()})")
    print(f"      temp git data: {format_size(total['tmp_bytes'])} in total, {format_size(average_size)} per repo "
          f"on average, largest: {format_size(largest_size)} ({largest_repo or '-'})")
    print(f"      dataset file: {dataset_size}")


def print_dataset_check(dataset_path: str, fixes: Fixes) -> None:
    """Check the labels of the whole dataset file, including rows from earlier runs: how many ordinary rows
    (label 0) are really known fixes (all three counts should be 0), and how strong the evidence behind the
    fix rows (label 1) is. `fixes` are all the known fix commits, from the OSV records."""
    fix_rows: set[tuple[str, str]] = set()
    ordinary_rows: list[tuple[str, str]] = []
    evidence_counts: EvidenceCounts = Counter()
    with open(dataset_path, encoding="utf-8") as dataset:
        for line in dataset:
            row: DatasetRow = json.loads(line)
            if row["label"] == 0:
                ordinary_rows.append((row["repo"], row["sha"]))
                continue
            fix_rows.add((row["repo"], row["sha"]))
            row_evidence = row.get("evidence", [])
            # a row without evidence counts as the weakest one
            strongest = next((evidence for evidence in EVIDENCE_ORDER if evidence in row_evidence), EVIDENCE_ORDER[-1])
            evidence_counts[strongest] += 1 # type: ignore

    fixes_of_any_repo = {sha for repo_fixes in fixes.values() for sha in repo_fixes}
    with_both_labels = 0
    only_ordinary = 0
    fix_of_another_repo = 0
    for repo, sha in ordinary_rows:
        if sha in fixes.get(repo, {}):
            if (repo, sha) in fix_rows:
                with_both_labels += 1
            else:
                only_ordinary += 1
        elif sha in fixes_of_any_repo:
            fix_of_another_repo += 1

    print("label-0 rows that are known fixes:")
    print(f"  also a label-1 row : {with_both_labels}   (train_model.py keeps the label-1 row: it is written first)")
    print(f"  only label 0       : {only_ordinary}   (train_model.py learns these fixes as ordinary commits)")
    print(f"  fix of another repo: {fix_of_another_repo}")
    print("label-1 rows by strongest evidence:")
    for evidence in EVIDENCE_ORDER:
        count = evidence_counts[evidence]
        print(f"  {evidence:<19}: {count}   ({count / max(1, evidence_counts.total()):.0%})")
