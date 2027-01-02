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
and is the only one that writes the dataset. The command is in cli.py:

    python cli.py build                         # full run
    python cli.py build --log --dump-fixes      # + log file and fix list (as the run command)
    python cli.py build --dry-run               # statistics only, no git
    python cli.py build --workdir ../trial_run  # everything in another folder
"""
from __future__ import annotations

import json
import os
import random
from collections import Counter
from concurrent.futures import Future, ThreadPoolExecutor, as_completed
from dataclasses import dataclass

from commit_collector import collect_commits
from dataset_statistics import format_size, print_build_summary, print_dataset_check, print_osv_statistics
from dataset_types import DatasetRow, Fixes, MalStats, RepoFixes, RepoResult, RepoStats
from osv_records import collect_fixes, count_evidence, evidence_rank, primary_id


@dataclass(frozen=True)
class BuildSettings:
    """The options of the build command. cli.py creates it directly from the command line, so every field has the
    name of an option there. The properties give the full paths."""
    # folder for everything that has no path of its own
    workdir: str
    # folder with the OSV records, None = in the work folder
    osv_dir: str | None = None
    # the dataset file, None = in the work folder
    out: str | None = None
    # file for the list of every fix commit found: None = don't write it, "" = in the work folder
    dump_fixes: str | None = None
    # file for a copy of the printed output: None = don't write it, "" = next to the dataset
    log: str | None = None
    # only print the statistics of the OSV records: no git, no dataset
    dry_run: bool = False
    # only trust GIT ranges and FIX links
    strict: bool = False
    # also take records that aren't about a PyPI package
    any_ecosystem: bool = False
    # repos that are too large to download
    skipped_repos: frozenset[str] = frozenset({"tensorflow/tensorflow", "pytorch/pytorch"})
    # order of the repos
    seed: int = 1
    # leave out the first repos in that order
    offset: int = 0
    # how many repos to build, 0 = all
    max_repos: int = 0
    max_fixes_per_repo: int = 12
    ordinary_per_fix: int = 2
    # how many commits before the first fix to download
    history_depth: int = 120
    # how many repos to download at the same time
    threads: int = 8

    @property
    def records_dir(self) -> str:
        return self.osv_dir or os.path.join(self.workdir, "osv_data", "PyPI")

    @property
    def dataset_path(self) -> str:
        return self.out or os.path.join(self.workdir, "dataset_osv.jsonl")

    @property
    def fixes_path(self) -> str | None:
        return os.path.join(self.workdir, "fixes_osv.json") if self.dump_fixes == "" else self.dump_fixes

    @property
    def log_path(self) -> str | None:
        return os.path.splitext(self.dataset_path)[0] + ".log" if self.log == "" else self.log


def save_repo(repo: str, rows: list[DatasetRow], dataset_path: str, done_path: str) -> None:
    """Add a finished repo's rows to the dataset, then mark the repo as done."""
    # written in one call, so that Ctrl-C can't leave only some of the repo's rows in the file
    lines = "".join(json.dumps(row) + "\n" for row in rows)
    with open(dataset_path, "a", encoding="utf-8") as dataset:
        dataset.write(lines)
    with open(done_path, "a", encoding="utf-8") as done_file:
        done_file.write(repo + "\n")


def read_finished_repos(done_path: str) -> set[str]:
    """The repos that earlier runs already built."""
    if not os.path.exists(done_path):
        return set()
    with open(done_path, encoding="utf-8") as done_file:
        return {line.strip() for line in done_file if line.strip()}


def choose_repos(fixes: Fixes, settings: BuildSettings) -> list[str]:
    """The repos of this build, in random order. The same seed always gives the same order, so --offset and
    --max-repos can split them into groups that don't overlap."""
    repos = sorted(repo for repo in fixes if repo not in settings.skipped_repos)
    random.Random(settings.seed).shuffle(repos)
    end = settings.offset + settings.max_repos if settings.max_repos else None
    return repos[settings.offset:end]


def choose_fixes(repo_fixes: RepoFixes, max_count: int) -> RepoFixes:
    """The fixes to download from one repo: strongest evidence first, then the earliest advisory."""
    ordered = sorted(repo_fixes.items(),
                     key=lambda fix: (evidence_rank(fix[1]), fix[1]["published"] or "9999", fix[0]))
    return dict(ordered[:max_count])


def build_repos(repos: list[str], fixes: Fixes, settings: BuildSettings, done_path: str) -> None:
    """Collect the commits of several repos at a time, save each repo as soon as it finishes, and print the
    progress and the totals."""
    # every repo's RepoStats added up, plus "repo_crashed"
    total: RepoStats = Counter()
    largest_size = 0
    largest_repo = ""
    executor = ThreadPoolExecutor(settings.threads)
    try:
        repo_of_future: dict[Future[RepoResult], str] = {}
        for repo in repos:
            # all the repo's fixes are passed too, so that none of them becomes an ordinary commit
            future = executor.submit(collect_commits, repo, choose_fixes(fixes[repo], settings.max_fixes_per_repo),
                                     set(fixes[repo]), settings.ordinary_per_fix, settings.history_depth)
            repo_of_future[future] = repo
        for finished, future in enumerate(as_completed(repo_of_future), start=1):
            # removed from the dict, so that the rows of finished repos don't stay in memory until the end
            repo = repo_of_future.pop(future)
            progress = f"[{finished}/{len(repos)}] {repo}"
            try:
                rows, stats = future.result()
                save_repo(repo, rows, settings.dataset_path, done_path)
            except Exception as error:
                total["repo_crashed"] += 1
                print(f"{progress} FAILED {str(error)[:100]}", flush=True)
                continue
            total.update(stats)
            if stats["tmp_bytes"] > largest_size:
                largest_size, largest_repo = stats["tmp_bytes"], repo
            unavailable = " (repo unavailable)" if stats["repo_unavailable"] else ""
            print(f"{progress} +{stats['pos']} -{stats['neg']}  {format_size(stats['tmp_bytes'])}{unavailable}",
                  flush=True)
    finally:
        # after Ctrl-C: don't start the repos that are still waiting
        executor.shutdown(wait=False, cancel_futures=True)
    print_build_summary(total, len(repos), largest_size, largest_repo, settings.dataset_path)


def build_dataset(settings: BuildSettings) -> None:
    """Build the dataset file, or continue a build that was stopped. Raises FileNotFoundError if there are no
    OSV records, and RuntimeError if they have no fix commits."""
    if not os.path.isdir(settings.records_dir):
        raise FileNotFoundError(f"{settings.records_dir} is not a folder - run python cli.py download first")
    malware: MalStats = {
        "repos": set(),
        "commit_repos": set(),
        "other_repos": set(),
    }
    fixes, osv_stats = collect_fixes(settings.records_dir, settings.strict, settings.any_ecosystem, malware)
    if not fixes:
        raise RuntimeError("no fix commits found in the OSV records (check --osv-dir)")
    print_osv_statistics(osv_stats, malware, fixes, count_evidence(fixes))
    if settings.fixes_path:
        main_ids = {repo: {sha: primary_id(info["ids"]) for sha, info in repo_fixes.items()}
                    for repo, repo_fixes in fixes.items()}
        with open(settings.fixes_path, "w") as fixes_file:
            json.dump(main_ids, fixes_file)
        print("fixes written to", settings.fixes_path)
    if settings.dry_run:
        return

    done_path = settings.dataset_path + ".done"
    finished_repos = read_finished_repos(done_path)
    chosen_repos = choose_repos(fixes, settings)
    repos_to_build = [repo for repo in chosen_repos if repo not in finished_repos]
    print(f"processing {len(repos_to_build)} repos (already done: {len(chosen_repos) - len(repos_to_build)}) "
          f"with {settings.threads} threads -> {settings.dataset_path}", flush=True)
    build_repos(repos_to_build, fixes, settings, done_path)
    if os.path.exists(settings.dataset_path):
        print_dataset_check(settings.dataset_path, fixes)
