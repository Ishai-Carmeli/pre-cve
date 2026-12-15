"""
feature_types.py - names for the data shapes used by features.py.

Type hints only: Python ignores them when the scripts run. VS Code uses them to show what a variable
holds when you hover over it.
"""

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
What the names in sections 1-3 mean: commit_features.md. The rules of section 4: security_patch_detector.py."""
