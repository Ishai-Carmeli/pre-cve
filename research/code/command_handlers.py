"""
command_handlers.py - one function for each command in cli.py: calls the services and prints the result.
"""
from __future__ import annotations

import os
import subprocess
import sys

from commit_filter import check_github_commit
from git_service import parse_commit_link
from model_service import load_model


def handle_check(link: str, workdir: str) -> None:
    """Print the decision about one commit on GitHub."""
    commit = parse_commit_link(link)
    if commit is None:
        sys.exit("use a link like https://github.com/owner/name/commit/<full sha>")
    repo_name, sha = commit

    try:
        saved_model = load_model(os.path.join(workdir, "model_osv.joblib"))
        decision = check_github_commit(repo_name, sha, saved_model)
    except (FileNotFoundError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
        sys.exit(f"could not check the commit: {error}")
    probability = decision["probability"]
    score = "no score" if probability is None else f"score {probability:.3f}"
    print(f"{decision['decision']}   {score}   {decision['reason']}")
