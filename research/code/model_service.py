"""
model_service.py - saves and loads the trained model, and scores commits with it.

    saved_model = load_model("model_osv.joblib")
    _, _, scores = predict(saved_model["models"], [text], [struct])
"""
from __future__ import annotations

import joblib
import numpy as np
from scipy.sparse import hstack

from feature_types import StructFeatures
from model_types import FittedModels, SavedModel

# weight of the text model in the final blend (chosen by cross-validation)
W_LR = 0.85


def save_model(path: str, saved_model: SavedModel) -> None:
    """Write the file that load_model reads."""
    joblib.dump(saved_model, path)


def load_model(path: str) -> SavedModel:
    """Load the file that train_model.py saved. Raises FileNotFoundError if it's missing, and ValueError if it was
    trained before the skip line existed."""
    saved_model: SavedModel = joblib.load(path)
    if "skip" not in saved_model["thresholds"]:
        raise ValueError(f"{path} has no skip line, so it must be trained again")
    return saved_model


def predict(
    m: FittedModels,
    text: list[str],
    struct: list[StructFeatures]
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """One score per commit from each model: the text model, gradient boosting, and the blend of both."""
    Xt = m["tf"].transform(text)
    Xs_raw = m["dv"].transform(struct) # type: ignore
    p_lr = m["lr"].predict_proba(hstack([Xt, m["sc"].transform(Xs_raw)]).tocsr())[:, 1] # type: ignore
    p_gb = m["gb"].predict_proba(Xs_raw.toarray())[:, 1] # type: ignore
    return p_lr, p_gb, W_LR * p_lr + (1 - W_LR) * p_gb
