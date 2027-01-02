"""
git_service.py - everything that runs git: downloads commits from GitHub and reads the code files they changed.

    repo = create_temp_repo("owner/name")
    fetch_commit(repo, "<full sha>", depth=2)
    read_code_files(repo, "53316b57", "53316b57^")
    delete_temp_repo(repo)
"""
from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import tempfile
import time
from collections.abc import Callable

from dataset_types import CommitInfo, FileChange
from file_rules import is_code_file, select_files

GIT_TIMEOUT_SECONDS = 240
FETCH_TIMEOUT_SECONDS = 300
FETCH_ATTEMPTS = 3
# without these, git stops and waits for a password when a repo is private or deleted
GIT_ENV = {
    **os.environ,
    "GIT_TERMINAL_PROMPT": "0",
    "GIT_ASKPASS": "true",
}
# GitHub only downloads a commit by its full sha
FULL_SHA = re.compile(r"[0-9a-f]{40}")
# the link of a commit, also when it was opened from a pull request (.../pull/12/commits/<sha>)
COMMIT_LINK = re.compile(r"https?://(?:www\.)?github\.com/([\w.-]+/[\w.-]+?)(?:\.git)?/"
                         r"(?:commit/|pull/\d+/commits/)([0-9a-fA-F]{7,40})(?![0-9A-Za-z])")
# the link of a repo, or of anything inside it
REPO_LINK = re.compile(r"https?://(?:www\.)?github\.com/([\w.-]+/[\w.-]+?)(?:\.git)?(?:[/#?].*)?$", re.IGNORECASE)
# parts of the messages that git prints when a repo is deleted or private
REPO_UNAVAILABLE = re.compile(r"not found|could not read Username|Authentication failed|access denied|"
                              r"Repository unavailable|DMCA|disabled", re.I)
# and when the network failed, so trying again can help
NETWORK_ERROR = re.compile(r"timed out|timeout|unable to access|Connection|reset|RPC failed|early EOF|"
                           r"HTTP/2|\b50[0234]\b|\b429\b|rate limit", re.I)


def run_git(repo: str, *args: str, timeout_seconds: int = GIT_TIMEOUT_SECONDS) -> str:
    """Run one git command in the repo and return what it prints. Raises RuntimeError with git's message if it
    fails."""
    result = subprocess.run(["git", "-C", repo, *args], capture_output=True, timeout=timeout_seconds, env=GIT_ENV)
    if result.returncode != 0:
        raise RuntimeError(result.stderr.decode("utf-8", "replace")[:300])
    return result.stdout.decode("utf-8", "replace")


def parse_commit_link(link: str) -> tuple[str, str] | None:
    """Split the link of a commit into the repo ("owner/name") and the sha, which can be short. Returns None if the
    text isn't such a link."""
    match = COMMIT_LINK.match(link.strip())
    if match is None:
        return None
    return match[1].lower(), match[2].lower()


def parse_repo_link(link: str) -> str | None:
    """The repo ("owner/name") of a link to it, or to anything inside it. Returns None if the text isn't such a link."""
    match = REPO_LINK.match(link.strip())
    if match is None:
        return None
    return match[1].lower()


def create_temp_repo(repo_name: str) -> str:
    """Create an empty git repo in a temporary folder, linked to github.com/<repo_name>. Returns the folder."""
    repo = tempfile.mkdtemp(prefix="osv_ds_")
    try:
        run_git(repo, "init", "-q")
        run_git(repo, "remote", "add", "origin", f"https://github.com/{repo_name}")
    except Exception:
        # the caller never gets the folder, so it can't delete it
        delete_temp_repo(repo)
        raise
    return repo


def fetch_commit(repo: str, sha: str, depth: int) -> None:
    """Download one commit and the depth-1 commits before it. Tries again if the network fails. Raises ValueError if
    the sha isn't a full one."""
    # also keeps text such as "--upload-pack=..." away from git, which would read it as an option
    if not FULL_SHA.fullmatch(sha):
        raise ValueError(f"{sha} isn't a full sha (40 characters of 0-9 and a-f)")
    for attempt in range(1, FETCH_ATTEMPTS + 1):
        try:
            run_git(repo, "fetch", "-q", f"--depth={depth}", "origin", sha, timeout_seconds=FETCH_TIMEOUT_SECONDS)
            return
        except (RuntimeError, subprocess.TimeoutExpired) as error:
            if attempt == FETCH_ATTEMPTS or not NETWORK_ERROR.search(str(error)):
                raise
        time.sleep(2 * attempt)


def is_repo_unavailable(error: Exception) -> bool:
    """True if a fetch failed because the repo is deleted or private."""
    return REPO_UNAVAILABLE.search(str(error)) is not None


def delete_temp_repo(repo: str) -> bool:
    """Delete the folder. Returns False if something in it couldn't be deleted, e.g. a locked file."""
    shutil.rmtree(repo, onexc=_delete_read_only)
    return not os.path.exists(repo)


def _delete_read_only(delete: Callable[[str], object], path: str, error: BaseException) -> None:
    """rmtree calls this when it can't delete a path. git makes its files read-only, and Windows doesn't delete
    those, so allow writing and try once more."""
    try:
        os.chmod(path, stat.S_IWRITE)
        delete(path)
    except OSError:
        pass


def read_commit(repo: str, sha: str) -> CommitInfo:
    """Everything about one commit except its files. Raises RuntimeError if the commit isn't in the repo."""
    # %H = full sha, %P = parents, %cI = commit date, %aI = author date, %B = message. The message is last, because
    # it can have many lines
    output = run_git(repo, "log", "-1", "--format=%H%n%P%n%cI%n%aI%n%B", "--end-of-options", sha + "^{commit}")
    full_sha, parents, commit_date, author_date, message = output.split("\n", 4)
    return {
        "sha": full_sha,
        "parents": parents.split(),
        "message": message,
        "commit_date": commit_date,
        "author_date": author_date,
    }


def list_earlier_commits(repo: str, sha: str, max_count: int) -> list[str]:
    """The shas of the commits before this one, newest first, without merges."""
    return run_git(repo, "rev-list", "--no-merges", "-n", str(max_count), sha + "^").split()


def read_code_files(repo: str, sha: str, parent_sha: str) -> list[FileChange]:
    """The code files the commit changed, before and after. The largest changes come first."""
    # quotepath=false: otherwise git escapes names such as café.py, and they don't end with .py
    changes = run_git(repo, "-c", "core.quotepath=false", "diff-tree", "--no-commit-id", "--name-status", "-r", "-M",
                      sha)
    files: list[FileChange] = []
    for line in changes.splitlines():
        # "M  path", "A  path" or "R100  old_path  new_path", separated by tabs
        status, *paths = line.split("\t")
        old_path, new_path = paths[0], paths[-1]
        if status[0] not in "MAR" or not is_code_file(new_path):
            continue
        # git can't show some paths, e.g. a submodule named chart.js. Skip only that path, not the whole commit
        try:
            before = "" if status == "A" else run_git(repo, "show", f"{parent_sha}:{old_path}")
            after = run_git(repo, "show", f"{sha}:{new_path}")
        except RuntimeError:
            continue
        files.append({
            "path": new_path,
            "status": status[0],
            "before": before,
            "after": after,
        })
    return select_files(files)
