"""
file_rules.py - which files of a commit the model sees. Training and the commit filter use the same rules, so a change
here also changes the next dataset.

    is_code_file("config.py")    # True
    is_code_file("README.md")    # False
"""
from __future__ import annotations

import re

from dataset_types import FileChange

MAX_FILE_CHARS = 120_000
MAX_FILES = 15

CODE_EXTENSIONS = (".py", ".pyx", ".pxd", ".c", ".h", ".cc", ".cpp", ".hpp", ".rs", ".go", ".js", ".ts", ".java")
DOC_PATH = re.compile(r"(^|/)(docs?|doc|examples?|changes?|changelog|news|license|readme|\.github)(/|\.|$)", re.I)
VENDOR_PATH = re.compile(r"(^|/)(vendor|vendored|third[_-]?party|node_modules|static|dist|build|_vendor)(/|$)|"
                         r"\.min\.(js|css)$|(^|/)(jquery|underscore|bootstrap)[^/]*\.js$", re.I)
TEST_PATH = re.compile(r"(^|/)(tests?|testing)(/|$)|(^|/)test_[^/]*$|_test\.py$|(^|/)conftest\.py$", re.I)


def is_code_file(path: str) -> bool:
    """False for tests, docs, copied libraries and anything that isn't code."""
    is_excluded = TEST_PATH.search(path) or DOC_PATH.search(path) or VENDOR_PATH.search(path)
    return path.lower().endswith(CODE_EXTENSIONS) and not is_excluded


def select_files(files: list[FileChange]) -> list[FileChange]:
    """Leave out the files that are too large, and keep the largest changes, largest first."""
    small_files = [file for file in files if max(len(file["before"]), len(file["after"])) <= MAX_FILE_CHARS]
    small_files.sort(key=lambda file: abs(len(file["after"]) - len(file["before"])), reverse=True)
    return small_files[:MAX_FILES]
