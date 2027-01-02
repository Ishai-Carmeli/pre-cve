"""
cli.py - the commands of this project and their options. command_handlers.py does the work.

    # everything: download, build and train
    python cli.py run

    # or step by step. Download the OSV records
    python cli.py download

    # build the dataset from them
    python cli.py build --log --dump-fixes

    # train the model on that dataset
    python cli.py train --log

    # print the highest weights of the trained model
    python cli.py weights

    # skip this commit, or forward it to the stronger model?
    python cli.py check https://github.com/owner/name/commit/<full sha>
"""
from __future__ import annotations

import argparse
import os

from build_dataset_osv import BuildSettings
from command_handlers import (
    CheckSettings,
    RunSettings,
    WeightsSettings,
    handle_build,
    handle_check,
    handle_download,
    handle_run,
    handle_train,
    handle_weights,
)
from download_osv import DownloadSettings
from train_model import TrainSettings

# research/osv_run, regardless of the folder the command is run from
DEFAULT_WORKDIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "osv_run")


def repo_names(text: str) -> frozenset[str]:
    """"owner/a, owner/b" -> {"owner/a", "owner/b"}"""
    return frozenset(name.strip().lower() for name in text.split(",") if name.strip())


def family_names(text: str) -> tuple[str, ...]:
    """"base,path" -> ("base", "path")"""
    return tuple(text.split(","))


def add_download_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--ecosystem", default=DownloadSettings.ecosystem, help="OSV ecosystem name (default PyPI)")
    parser.add_argument("--workdir", default=DEFAULT_WORKDIR,
                        help="folder for all inputs and outputs (default: research/osv_run)")
    parser.add_argument("--out-dir", default=None,
                        help="parent folder; records go to <out-dir>/<ecosystem>/ (default: <workdir>/osv_data, "
                             "so the records end up in <workdir>/osv_data/PyPI/)")
    parser.add_argument("--url", default=None, help="override the download URL (mirror, or file:///... for tests)")
    parser.add_argument("--zip", dest="local_zip", default=None,
                        help="use this already-downloaded zip instead of downloading")
    parser.add_argument("--force", action="store_true", help="download and extract again even if records exist")
    parser.add_argument("--keep-zip", action="store_true", help="keep the zip file after extraction")


def add_dataset_options(parser: argparse.ArgumentParser) -> None:
    """The options that build and run share."""
    parser.add_argument("--max-repos", type=int, default=BuildSettings.max_repos,
                        help="0 = all repos (default); otherwise process this many, e.g. 50 for a trial run")
    parser.add_argument("--max-pos-per-repo", dest="max_fixes_per_repo", type=int,
                        default=BuildSettings.max_fixes_per_repo,
                        help="at most N fix commits per repo, strongest evidence first (then the earliest advisory)")
    parser.add_argument("--depth", dest="history_depth", type=int, default=BuildSettings.history_depth,
                        help="history depth fetched around the first fix")
    parser.add_argument("--threads", type=int, default=BuildSettings.threads,
                        help="how many repos to download at the same time")
    parser.add_argument("--strict", action="store_true",
                        help="only trust GIT ranges and FIX-type references (drop generic web links to commits)")


def add_build_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--workdir", default=DEFAULT_WORKDIR,
                        help="folder for all inputs and outputs (default: research/osv_run)")
    parser.add_argument("--osv-dir", default=None,
                        help="folder with OSV *.json records (default: <workdir>/osv_data/PyPI, from the download command)")
    parser.add_argument("--out", default=None, help="the dataset (default: <workdir>/dataset_osv.jsonl)")
    add_dataset_options(parser)
    parser.add_argument("--offset", type=int, default=BuildSettings.offset,
                        help="skip the first N repos (e.g. for a disjoint hold-out set)")
    parser.add_argument("--neg-per-pos", dest="ordinary_per_fix", type=int, default=BuildSettings.ordinary_per_fix,
                        help="ordinary commits per fix commit")
    parser.add_argument("--skip", dest="skipped_repos", type=repo_names, default=BuildSettings.skipped_repos,
                        help="comma list of huge repos to skip (default: tensorflow/tensorflow,pytorch/pytorch)")
    parser.add_argument("--any-ecosystem", action="store_true",
                        help="do not require the record to be a PyPI package")
    parser.add_argument("--seed", type=int, default=BuildSettings.seed, help="seed of the repo shuffle")
    parser.add_argument("--dump-fixes", nargs="?", const="", default=None, metavar="PATH",
                        help="also write every fix commit found, as {repo: {sha: id}} json; without PATH: "
                             "<workdir>/fixes_osv.json (overwritten on every run)")
    parser.add_argument("--dry-run", action="store_true", help="print statistics and stop (no git, no dataset)")
    parser.add_argument("--log", nargs="?", const="", default=None, metavar="PATH",
                        help="also copy the printed output to a log file; without PATH: <out without .jsonl>.log "
                             "(overwritten on every run)")


def add_train_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--workdir", default=DEFAULT_WORKDIR,
                        help="folder for all inputs and outputs (default: research/osv_run)")
    parser.add_argument("--data", default=None, help="the dataset (default: <workdir>/dataset_osv.jsonl)")
    parser.add_argument("--cache", default=None,
                        help="feature cache, reused without checking (default: <workdir>/features_osv.pkl)")
    parser.add_argument("--out", default=None, help="the trained model (default: <workdir>/model_osv.joblib)")
    parser.add_argument("--prior", type=float, default=TrainSettings.prior,
                        help="assumed share of security commits in real traffic")
    parser.add_argument("--families", type=family_names, default=TrainSettings.families,
                        help="feature families to train on (base,calls,ast,ctx,path); default = the best measured: "
                             "base,path")
    parser.add_argument("--log", nargs="?", const="", default=None, metavar="PATH",
                        help="also copy the printed output to a log file; without PATH: <workdir>/train_osv.log "
                             "(overwritten on every run)")


def add_run_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--workdir", default=DEFAULT_WORKDIR,
                        help="folder for all outputs (default: research/osv_run)")
    add_dataset_options(parser)
    parser.add_argument("--refresh", action="store_true", help="download OSV again (it is updated daily)")
    parser.add_argument("--zip", dest="local_zip", default=None, help="OSV zip you downloaded by hand")
    parser.add_argument("--no-train", action="store_true", help="stop after building the dataset")


def add_weights_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--workdir", default=DEFAULT_WORKDIR,
                        help="folder with model_osv.joblib (default: research/osv_run)")


def add_check_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("link", help="https://github.com/owner/name/commit/<full sha>")
    parser.add_argument("--workdir", default=DEFAULT_WORKDIR,
                        help="folder with model_osv.joblib (default: research/osv_run)")


def main() -> None:
    parser = argparse.ArgumentParser(description="The commands of this project.")
    commands = parser.add_subparsers(required=True, metavar="command")

    run_parser = commands.add_parser("run", help="download, build and train, one after the other")
    add_run_options(run_parser)
    run_parser.set_defaults(handler=handle_run, settings_type=RunSettings)

    download_parser = commands.add_parser("download", help="download the OSV records")
    add_download_options(download_parser)
    download_parser.set_defaults(handler=handle_download, settings_type=DownloadSettings)

    build_parser = commands.add_parser("build", help="build the dataset from the OSV records")
    add_build_options(build_parser)
    build_parser.set_defaults(handler=handle_build, settings_type=BuildSettings)

    train_parser = commands.add_parser("train", help="train the model on the dataset")
    add_train_options(train_parser)
    train_parser.set_defaults(handler=handle_train, settings_type=TrainSettings)

    weights_parser = commands.add_parser("weights", help="print the highest weights of the trained model")
    add_weights_options(weights_parser)
    weights_parser.set_defaults(handler=handle_weights, settings_type=WeightsSettings)

    check_parser = commands.add_parser("check", help="skip a commit, or forward it to the stronger model?")
    add_check_options(check_parser)
    check_parser.set_defaults(handler=handle_check, settings_type=CheckSettings)

    options = vars(parser.parse_args())
    handler = options.pop("handler")
    settings_type = options.pop("settings_type")
    # every option becomes the field with the same name, e.g. --workdir -> settings.workdir
    handler(settings_type(**options))


if __name__ == "__main__":
    main()
