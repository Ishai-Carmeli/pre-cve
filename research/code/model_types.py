"""
model_types.py - names for the data shapes of the trained models in train_model.py.

Type hints only: they don't change what the scripts do. VS Code uses them to show what a variable
holds when you hover over it.
"""
from typing import TypedDict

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


class Thresholds(TypedDict):
    """The scores that decide what happens to a commit. Saved in the model file together with the models."""
    # a commit that scores below this is skipped; all the others are forwarded to the stronger model
    skip: float
    # the best F1 on our dataset. Only commit_analyzer.py uses it, until it uses skip instead
    binary: float
