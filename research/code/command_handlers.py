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
from my_logger import start_logging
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
