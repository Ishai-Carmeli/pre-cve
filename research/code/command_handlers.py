"""
command_handlers.py - one function for each command in cli.py: calls the services and prints the result. Every function
gets one settings object, which cli.py creates from the command line.
"""
from __future__ import annotations

import os
import subprocess
import sys
from dataclasses import dataclass

from build_dataset_osv import BuildSettings, build_dataset
from commit_filter import check_github_commit
from download_osv import DownloadSettings, download_records
from git_service import parse_commit_link
from model_service import load_model
from my_logger import start_logging, stop_logging
from print_weights import print_weights
from train_model import TrainSettings, train_model


def handle_download(settings: DownloadSettings) -> None:
    """Download the OSV records."""
    try:
        download_records(settings)
    except (FileNotFoundError, RuntimeError) as error:
        sys.exit(str(error))


def handle_build(settings: BuildSettings) -> None:
    """Build the dataset, and print the command that trains on it."""
    data_dir = os.path.dirname(os.path.abspath(settings.dataset_path))
    os.makedirs(data_dir, exist_ok=True)
    if settings.log_path:
        start_logging(settings.log_path)
    try:
        build_dataset(settings)
    except (FileNotFoundError, RuntimeError) as error:
        sys.exit(str(error))
    except KeyboardInterrupt:
        print("\ninterrupted - finished repos are saved; run the same command again to continue", flush=True)
        sys.exit(130)
    if not settings.dry_run:
        print(f"next: python cli.py train --data {settings.dataset_path} "
              f"--cache {os.path.join(data_dir, 'features_osv.pkl')} "
              f"--out {os.path.join(data_dir, 'model_osv.joblib')}")


def handle_train(settings: TrainSettings) -> None:
    """Train the model on a dataset that build made."""
    # created first: otherwise a missing folder is noticed only after calculating the features, which takes minutes
    os.makedirs(settings.workdir, exist_ok=True)
    if settings.log_path:
        start_logging(settings.log_path)
    try:
        train_model(settings)
    except FileNotFoundError as error:
        sys.exit(str(error))


@dataclass(frozen=True)
class RunSettings:
    """The options of the run command. Everything else gets the default of the command that does the step."""
    # folder for all the files
    workdir: str
    # how many repos to build, 0 = all
    max_repos: int
    max_fixes_per_repo: int
    # how many commits before the first fix to download
    history_depth: int
    # how many repos to download at the same time
    threads: int
    # only trust GIT ranges and FIX links
    strict: bool
    # download the OSV records again
    refresh: bool
    # a zip of the OSV records that is already on this computer, None = download it
    local_zip: str | None
    # stop after the dataset
    no_train: bool


def handle_run(settings: RunSettings) -> None:
    """Download, build and train, one after the other. A step that fails ends the program."""
    # the full path, so that the logs show where the files are
    workdir = os.path.abspath(settings.workdir)

    print("\n=== step 1: download ===", flush=True)
    handle_download(DownloadSettings(workdir, local_zip=settings.local_zip, force=settings.refresh))

    print("\n=== step 2: build ===", flush=True)
    build_settings = BuildSettings(
        workdir,
        # "" = write them, with the default names
        dump_fixes="",
        log="",
        strict=settings.strict,
        max_repos=settings.max_repos,
        max_fixes_per_repo=settings.max_fixes_per_repo,
        history_depth=settings.history_depth,
        threads=settings.threads,
    )
    handle_build(build_settings)
    stop_logging()
    dataset_path = build_settings.dataset_path
    if settings.no_train:
        print(f"\ndataset ready: {dataset_path}")
        return
    if not os.path.exists(dataset_path):
        sys.exit("no dataset was produced - nothing to train on")

    print("\n=== step 3: train ===", flush=True)
    train_settings = TrainSettings(workdir, log="")
    # training uses an existing feature cache without checking it, so delete it if the dataset is newer
    cache_path = train_settings.cache_path
    if os.path.exists(cache_path) and os.path.getmtime(cache_path) < os.path.getmtime(dataset_path):
        os.remove(cache_path)
        print("dataset changed since the last run -> features will be recomputed")
    handle_train(train_settings)
    stop_logging()
    print(f"\nall done.\n  dataset: {dataset_path}\n  model  : {train_settings.model_path}")


@dataclass(frozen=True)
class WeightsSettings:
    """The options of the weights command."""
    # folder with the trained model
    workdir: str


def handle_weights(settings: WeightsSettings) -> None:
    """Print the highest weights of the trained model."""
    try:
        print_weights(os.path.join(settings.workdir, "model_osv.joblib"))
    except FileNotFoundError as error:
        sys.exit(str(error))


@dataclass(frozen=True)
class CheckSettings:
    """The options of the check command."""
    # https://github.com/owner/name/commit/<full sha>
    link: str
    # folder with the trained model
    workdir: str


def handle_check(settings: CheckSettings) -> None:
    """Print the decision about one commit on GitHub."""
    commit = parse_commit_link(settings.link)
    if commit is None:
        sys.exit("use a link like https://github.com/owner/name/commit/<full sha>")
    repo_name, sha = commit

    try:
        saved_model = load_model(os.path.join(settings.workdir, "model_osv.joblib"))
        decision = check_github_commit(repo_name, sha, saved_model)
    except (FileNotFoundError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
        sys.exit(f"could not check the commit: {error}")
    probability = decision["probability"]
    score = "no score" if probability is None else f"score {probability:.3f}"
    print(f"{decision['decision']}   {score}   {decision['reason']}")
