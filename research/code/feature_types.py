"""
feature_types.py - names for the data shapes used by features.py and train_model.py.

Type hints only: Python ignores them when the scripts run. VS Code uses them to show what a variable
holds when you hover over it.
"""
from typing import TypedDict

import numpy as np


Tokens = list[str]
"""The words of a commit, each starting with a prefix that says where it came from. Repeats are kept.

Example: config.py changes from

    - data = yaml.load(path)
    + if not path:
    +     raise ValueError
    + data = yaml.safe_load(path)

    1. File path - used by default
        P:config.py P:~config P:~py

    2. Words in added (A:) and removed (R:) lines - used by default
        A:if A:~if A:not A:~not A:path A:~path A:raise A:~raise A:valueerror A:~value A:~error
        A:data A:~data A:yaml.safe_load A:~yaml A:~safe A:~load A:path A:~path
        R:data R:~data R:yaml.load R:~yaml R:~load R:path R:~path

    3. Calls (K:) and imports (M:), + added, - removed
        K:+yaml.safe_load K:-yaml.load K:~+safe_load K:~-load

    4. Syntax tree (S:), + added, - removed
        S:+If S:+If>Raise S:+If>UnaryOp S:+Load S:+Load S:+Module>If S:+Name S:+Name S:+Name>Load
        S:+Name>Load S:+Not S:+Raise S:+Raise>Name S:+Un:Not S:+UnaryOp S:+UnaryOp>Name S:+UnaryOp>Not

    5. Around the change: function (F:), class (C:), unchanged lines (X:)
        none here

A ~ marks a part of a longer word. What each prefix means: features.py. More detail: docs/commit_features.md."""


StructFeatures = dict[str, float]
"""What kind of change one commit is, in numbers: name -> value. One dictionary per commit, covering all its files.

Example: two commits, each changing one file. "-" means the name isn't in the dictionary.

    A:  - data = yaml.load(path)               B:  - print("debug")
        + if not path:
        +     raise ValueError
        + data = yaml.safe_load(path)

                                     A       B
    1. Size
        n_files                   0.69    0.69
        n_py                      0.69    0.69
        lines_added               1.39    0
        lines_removed             0.69    0.69
        net_lines                 1.10   -0.69
        n_regions                 0.69    0.69
        sensitive_files           0       0
        sensitive_frac            0       0
        small_change              1       1
        tiny_change               1       1

    2. Kinds of changed lines
        A:if                      0.69    -
        A:raise                   0.69    -
        A:os                      1.10    -
        R:os                      0.69    -
        R:string                  -       0.69

    3. Whole file, after minus before
        d_guard                   0.69    0
        d_len_checks              0       0
        d_isinstance              0       0
        d_calls                   0      -0.69
        d_imports                 0       0
        ast_same                  0       0

    4. Security rules
        rule:unsafe-yaml-load     4       -
        rule:new-input-guard      2       -
        rule_total                6       0

Counts are stored as ln(1 + count): 0.69 is 1, 1.10 is 2, 1.39 is 3. A minus sign means a decrease.
What the names in sections 1-3 mean: docs/commit_features.md. The rules of section 4: security_rules.py."""


class FeatureCache(TypedDict):
    """The features of the whole dataset, as load() in train_model.py returns them (and as features_osv.pkl
    stores them). The four entries are in the same order: position i in each one is the same commit."""
    # 1 = fix commit, 0 = ordinary commit
    y: np.ndarray
    # repo "owner/name" of each commit, so cross-validation keeps a repo in one fold
    groups: np.ndarray
    # the text document of each commit (all families, before filter_text)
    text: list[str]
    # the numbers of each commit
    struct: list[StructFeatures]
