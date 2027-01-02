"""
print_weights.py - the columns with the highest weights in the text model of a trained model. The command is in cli.py:

    python cli.py weights                     # the model in research/osv_run
    python cli.py weights --workdir my_run    # the model in another folder
"""
from __future__ import annotations

import joblib

from model_types import FittedModels


def print_weights(model_path: str) -> None:
    """Print the 100 columns that push a commit most towards "security fix", and the intercept. Raises
    FileNotFoundError if there is no model."""
    # not load_model(): it refuses models from before the skip line, and their weights can still be printed
    models: FittedModels = joblib.load(model_path)["models"]

    # column names, in the same order as the weights: first the words, then the struct names
    names = list(models["tf"].get_feature_names_out()) + list(models["dv"].feature_names_)
    weights = models["lr"].coef_[0]

    # highest weight first
    ranked = sorted(zip(names, weights), key=lambda pair: pair[1], reverse=True)

    for position, (name, weight) in enumerate(ranked[:100], start=1):
        print(f"{position:>3}  {weight:+.3f}  {name}")

    print("b:", models["lr"].intercept_[0])
