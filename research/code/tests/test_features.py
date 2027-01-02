"""
Tests for features.py: a small code change goes in, and the words and numbers that the model gets must come out.
The expected values are explained in docs/commit_features.md. Run from research/code/:

    pytest
"""
import math

import pytest

from dataset_types import FileChange
from feature_types import StructFeatures
from features import commit_features, filter_text

YAML_BEFORE = """\
class Config:
    def read(self, path):
        data = yaml.load(path)
        return data
"""
YAML_AFTER = """\
class Config:
    def read(self, path):
        if not path:
            raise ValueError
        data = yaml.safe_load(path)
        return data
"""


def changed_file(path: str, before: str, after: str) -> FileChange:
    return {
        "path": path,
        "status": "M",
        "before": before,
        "after": after,
    }


def stored(count: int) -> float:
    """How features.py stores a count, so that huge commits don't dominate: 1 -> 0.69, 3 -> 1.39."""
    return math.log(1 + count)


def matched_rules(struct: StructFeatures) -> list[str]:
    return [name for name in struct if name.startswith("rule:")]


def test_numbers_of_a_security_fix() -> None:
    _, struct = commit_features([changed_file("app/config.py", YAML_BEFORE, YAML_AFTER)])

    assert struct == pytest.approx({
        # size of the commit
        "n_files": stored(1),
        "n_py": stored(1),
        "lines_added": stored(3),
        "lines_removed": stored(1),
        "net_lines": stored(2),
        "n_regions": stored(1),
        "sensitive_files": 0,
        "sensitive_frac": 0,
        "small_change": 1,
        "tiny_change": 1,
        # kinds of changed lines
        "A:if": stored(1),
        "A:raise": stored(1),
        "A:os": stored(2),
        "R:os": stored(1),
        # the whole file, after minus before
        "d_guard": stored(1),
        "d_len_checks": 0,
        "d_isinstance": 0,
        "d_calls": 0,
        "d_imports": 0,
        "ast_same": 0,
        # security rules
        "rule:unsafe-yaml-load": 4.0,
        "rule:new-input-guard": 2.0,
        "rule_total": 6.0,
    })


def test_words_of_a_security_fix() -> None:
    text, _ = commit_features([changed_file("app/config.py", YAML_BEFORE, YAML_AFTER)], families=("base", "path"))

    words = text.split()
    assert [word for word in words if word.startswith("P:")] == [
        "P:app", "P:~app", "P:config.py", "P:~config", "P:~py",
    ]
    assert [word for word in words if word.startswith("R:")] == [
        "R:data", "R:~data", "R:yaml.load", "R:~yaml", "R:~load", "R:path", "R:~path",
    ]
    assert [word for word in words if word.startswith("A:")] == [
        "A:if", "A:~if", "A:not", "A:~not", "A:path", "A:~path",
        "A:raise", "A:~raise", "A:valueerror", "A:~value", "A:~error",
        "A:data", "A:~data", "A:yaml.safe_load", "A:~yaml", "A:~safe", "A:~load", "A:path", "A:~path",
    ]


def test_only_the_chosen_word_families_are_kept() -> None:
    text = "P:app A:data R:path X:self F:read C:config K:+yaml.safe_load M:+html S:+If"

    assert filter_text(text, ("base", "path")) == "P:app A:data R:path"
    assert filter_text(text, ("calls",)) == "K:+yaml.safe_load M:+html"


def test_new_checks_are_counted_in_the_whole_file() -> None:
    before = """\
def save(name, data):
    write(name, data)
"""
    after = """\
import html

def save(name, data):
    if not isinstance(name, str):
        raise TypeError
    if len(data) > 100:
        return None
    write(html.escape(name), data)
"""
    _, struct = commit_features([changed_file("app/store.py", before, after)])

    assert struct["d_guard"] == pytest.approx(stored(2))
    assert struct["d_len_checks"] == pytest.approx(stored(1))
    assert struct["d_isinstance"] == pytest.approx(stored(1))
    assert struct["d_calls"] == pytest.approx(stored(3))
    assert struct["d_imports"] == pytest.approx(stored(1))

    # the opposite change: the same checks are removed
    _, struct = commit_features([changed_file("app/store.py", after, before)])
    assert struct["d_guard"] == pytest.approx(-stored(2))


def test_a_changed_comment_is_not_a_code_change() -> None:
    before = "# opens the file\nx = 1\n"
    after = "# reads the file\nx = 1\n"
    _, struct = commit_features([changed_file("app/config.py", before, after)])

    assert struct["ast_same"] == pytest.approx(stored(1))
    assert matched_rules(struct) == []
    assert struct["rule_total"] == 0


def test_python_that_cannot_be_parsed_still_gets_features() -> None:
    text, struct = commit_features([changed_file("app/config.py", "print 'old python'\n", "print 'new python'\n")])

    assert "A:new" in text.split()
    assert struct["lines_added"] == pytest.approx(stored(1))
    # these need the parsed code, so they are missing
    assert "d_guard" not in struct
    assert "ast_same" not in struct


def test_files_of_one_commit_are_added_up() -> None:
    _, struct = commit_features([
        changed_file("app/auth.py", "a = 1\n", "a = 2\nb = 3\n"),
        changed_file("src/main.c", "int a;\n", "int b;\n"),
    ])

    assert struct["n_files"] == pytest.approx(stored(2))
    assert struct["n_py"] == pytest.approx(stored(1))
    assert struct["lines_added"] == pytest.approx(stored(3))
    assert struct["lines_removed"] == pytest.approx(stored(2))
    # auth.py has a security-related name, main.c doesn't
    assert struct["sensitive_files"] == pytest.approx(stored(1))
    assert struct["sensitive_frac"] == pytest.approx(1 / 2)
