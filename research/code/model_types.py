"""
model_types.py - names for the data shapes of the trained models in train_model.py.

Type hints only: they don't change what the scripts do. VS Code uses them to show what a variable
holds when you hover over it.
"""
from typing import Literal, TypedDict

import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.feature_extraction import DictVectorizer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import MaxAbsScaler


class FittedModels(TypedDict):
    """Everything fit_models() learned from the training commits. predict() needs all of it."""
    # turns each commit's text into word weights
    tf: TfidfVectorizer
    # turns each commit's struct dictionary into a row of numbers, one column per name
    dv: DictVectorizer
    # scales each struct column by its largest absolute value, for lr only
    sc: MaxAbsScaler
    # the text model: logistic regression on the word weights and the scaled struct numbers
    lr: LogisticRegression
    # the structure model: gradient boosting on the unscaled struct numbers
    gb: HistGradientBoostingClassifier


class ModelScores(TypedDict):
    """The scores of all the commits from each model, as cross_validate() returns them. Position i in each array is
    the same commit."""
    text_model: np.ndarray
    structure_model: np.ndarray
    # the final score: 85% text model, 15% structure model
    blended: np.ndarray


class Thresholds(TypedDict):
    """The scores that decide what happens to a commit. Saved in the model file together with the models."""
    # a commit that scores below this is skipped; all the others are forwarded to the stronger model
    skip: float
    # the best F1 on our dataset. Only the table in the training log uses it
    binary: float


class SavedModel(TypedDict):
    """The content of the model file that train_model.py writes."""
    models: FittedModels
    thresholds: Thresholds
    # the token families used in training, e.g. ("base", "path"). New commits must use the same ones
    families: tuple[str, ...]
    # number of commits it was trained on
    n_train: int
    # the assumed share of fixes in real life
    prior: float


class CommitDecision(TypedDict):
    """What check_commit() in commit_filter.py decided about one commit."""
    # the full sha
    sha: str
    # "forward" = send it to the stronger model
    decision: Literal["skip", "forward"]
    # the model's score; None if the commit was decided without the model
    probability: float | None
    reason: str
