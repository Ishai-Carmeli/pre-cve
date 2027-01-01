"""
commit_filter.py - decide if a commit should be skipped or forwarded to the stronger model.

    from model_service import load_model

    saved_model = load_model("model_osv.joblib")
    check_commit("/path/to/repo", "53316b57", saved_model)
    check_github_commit("owner/name", "<full sha>", saved_model)
"""
from __future__ import annotations

import re

from dataset_types import FileChange
from features import commit_features
from git_service import create_temp_repo, delete_temp_repo, fetch_commit, read_code_files, read_commit
from model_service import predict
from model_types import CommitDecision, SavedModel

# e.g. CVE-2026-1234, GHSA-w799-prg3-cx77 or PYSEC-2026-4358
ADVISORY_ID = re.compile(r"\b(CVE-\d{4}-\d{4,}|GHSA(-[0-9a-z]{4}){3}|PYSEC-\d{4}-\d+)\b", re.IGNORECASE)


def score_files(files: list[FileChange], saved_model: SavedModel) -> float:
    """The model's score for one commit, from 0 (ordinary) to 1 (security fix)."""
    text, struct = commit_features(files, saved_model["families"])
    _, _, blended_scores = predict(saved_model["models"], [text], [struct])
    return float(blended_scores[0])


def check_commit(repo: str, sha: str, saved_model: SavedModel) -> CommitDecision:
    """Decide what to do with one commit of a local repo."""
    commit = read_commit(repo, sha)
    full_sha = commit["sha"]
    # no score can overrule this, so the model isn't used
    if ADVISORY_ID.search(commit["message"]):
        return {"sha": full_sha, "decision": "forward", "probability": None, "reason": "message names an advisory"}

    # the commits that a merge brings in are checked one by one
    if len(commit["parents"]) != 1:
        return {"sha": full_sha, "decision": "skip", "probability": None, "reason": "merge or first commit"}

    files : list[FileChange] = read_code_files(repo, full_sha, commit["parents"][0])
    if not files:
        return {"sha": full_sha, "decision": "skip", "probability": None, "reason": "no code files to score"}

    probability = score_files(files, saved_model)
    if probability < saved_model["thresholds"]["skip"]:
        return {"sha": full_sha, "decision": "skip", "probability": probability, "reason": "below the skip line"}
    return {"sha": full_sha, "decision": "forward", "probability": probability, "reason": "above the skip line"}


def check_github_commit(repo_name: str, sha: str, saved_model: SavedModel) -> CommitDecision:
    """Download one commit from GitHub, decide what to do with it, and delete the download. Raises ValueError if the
    sha isn't a full one, because GitHub doesn't accept short ones."""
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ValueError(f"{sha} isn't a full sha (40 characters of 0-9 and a-f)")
    repo = create_temp_repo(repo_name)
    try:
        # depth=2: the commit and its parent, which has the files as they were before
        fetch_commit(repo, sha, depth=2)
        return check_commit(repo, sha, saved_model)
    finally:
        delete_temp_repo(repo)
