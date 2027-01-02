"""
Tests for train_model.py: the skip line, the split of the repos in cross-validation, and saving the model. They use
made-up commits, so they need no dataset. Run from research/code/:

    pytest
"""
from pathlib import Path

import numpy as np
import pytest

import train_model
from feature_types import FeatureCache, StructFeatures
from model_service import load_model, predict, save_model
from model_types import SavedModel


def test_skip_line_is_the_highest_one_that_catches_enough_fixes() -> None:
    fix_scores = [0.95, 0.90, 0.80, 0.70, 0.65, 0.60, 0.50, 0.40, 0.30, 0.10]
    ordinary_scores = [0.85, 0.45, 0.35, 0.25, 0.20, 0.05]
    labels = np.array([1] * len(fix_scores) + [0] * len(ordinary_scores))
    scores = np.array(fix_scores + ordinary_scores)

    # 8 of the 10 fixes are not enough for 86%, so the line must be at the score of the 9th
    assert train_model.choose_skip_threshold(labels, scores, target_recall=0.86) == 0.30
    # 9 of 10 is exactly 90%, which is enough
    assert train_model.choose_skip_threshold(labels, scores, target_recall=0.90) == 0.30
    # all the fixes
    assert train_model.choose_skip_threshold(labels, scores, target_recall=1.0) == 0.10


def test_a_repo_is_never_in_both_training_and_test(monkeypatch: pytest.MonkeyPatch) -> None:
    # 40 commits from 10 repos. The text of a commit is the name of its repo, and its only number is its position
    repos = [f"owner/repo{position % 10}" for position in range(40)]
    features: FeatureCache = {
        "y": np.array([1] * 20 + [0] * 20),
        "groups": np.array(repos),
        "text": repos,
        "struct": [{"position": position} for position in range(40)],
    }

    # replaces the real training: the "model" is only the set of repos it was trained on
    def remember_repos(text: list[str], struct: list[StructFeatures], labels: np.ndarray) -> set[str]:
        return set(text)

    # replaces the real scoring: the score of a commit is its position
    def score_by_position(
        trained_repos: set[str],
        text: list[str],
        struct: list[StructFeatures]
    ) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
        assert trained_repos.isdisjoint(text)
        # the other 4 of the 5 folds
        assert len(trained_repos) == 8
        positions = np.array([numbers["position"] for numbers in struct])
        return positions, positions, positions

    monkeypatch.setattr(train_model, "fit_models", remember_repos)
    monkeypatch.setattr(train_model, "predict", score_by_position)
    scores = train_model.cross_validate(features)

    # every commit got a score, and it's its own
    assert scores["blended"].tolist() == list(range(40))


def test_a_saved_model_gives_the_same_scores_after_loading(tmp_path: Path) -> None:
    # 30 fixes that add a check, and 30 ordinary commits that change a version
    text = ["A:if A:raise A:path"] * 30 + ["A:version A:name A:path"] * 30
    struct: list[StructFeatures] = [{"rule_total": 2.0, "lines_added": 1.0}] * 30 + [{"lines_added": 2.0}] * 30
    labels = np.array([1] * 30 + [0] * 30)
    saved_model: SavedModel = {
        "models": train_model.fit_models(text, struct, labels),
        "thresholds": {
            "skip": 0.3,
            "binary": 0.5,
        },
        "n_train": 60,
        "prior": 0.02,
        "families": ("base", "path"),
    }
    model_path = str(tmp_path / "model.joblib")

    save_model(model_path, saved_model)
    loaded_model = load_model(model_path)

    _, _, scores_before = predict(saved_model["models"], text, struct)
    _, _, scores_after = predict(loaded_model["models"], text, struct)
    assert scores_after.tolist() == scores_before.tolist()
    # the model did learn something: otherwise all the scores would be the same, and the line above proves little
    assert scores_after[0] > 0.5 > scores_after[-1]
    assert loaded_model["thresholds"] == saved_model["thresholds"]
    assert loaded_model["families"] == saved_model["families"]
