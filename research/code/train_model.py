"""
train_model.py - train + honestly evaluate the silent-security-fix classifier. The command is in cli.py:

    python cli.py train                     # research/osv_run/dataset_osv.jsonl -> research/osv_run/model_osv.joblib
    python cli.py train --workdir my_run    # the same file names, in another folder
    python cli.py train --log               # also save everything printed to research/osv_run/train_osv.log

Evaluation = 5-fold GroupKFold BY REPOSITORY: the model is always tested on projects it
has never seen (otherwise it would just memorise project-specific vocabulary).
Reported: ROC-AUC, PR-AUC, recall at fixed false-positive rates, and the precision you
should expect in real life, where security commits are rare (prior given by --prior).
"""
from __future__ import annotations

import json
import multiprocessing as mp
import os
import pickle
import warnings
from dataclasses import dataclass

import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.feature_extraction import DictVectorizer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, roc_auc_score, roc_curve
from sklearn.model_selection import GroupKFold
from sklearn.preprocessing import MaxAbsScaler
from scipy.sparse import hstack

from feature_types import FeatureCache, StructFeatures
from features import LEGACY_FAMILIES, commit_features, filter_text
from model_service import predict, save_model
from model_types import FittedModels, ModelScores, SavedModel, Thresholds

# share of the fixes that must be forwarded to the stronger model. A higher value loses fewer fixes, but forwards
# more ordinary commits
SKIP_LINE_RECALL = 0.90


@dataclass(frozen=True)
class TrainSettings:
    """The options of the train command. cli.py creates it directly from the command line, so every field has the
    name of an option there. The properties give the full paths."""
    # folder for the model and the log, and for the dataset and the features if they have no path of their own
    workdir: str
    # the dataset file, None = in the work folder
    data: str | None = None
    # file with the features of the dataset, None = in the work folder. Calculated only if it doesn't exist
    cache: str | None = None
    # also write the printed output to train_osv.log
    log: bool = False
    # the assumed share of security fixes among real commits
    prior: float = 0.02
    # which groups of words the model learns from, e.g. ("base", "path")
    families: tuple[str, ...] = LEGACY_FAMILIES

    @property
    def dataset_path(self) -> str:
        return self.data or os.path.join(self.workdir, "dataset_osv.jsonl")

    @property
    def cache_path(self) -> str:
        return self.cache or os.path.join(self.workdir, "features_osv.pkl")

    @property
    def model_path(self) -> str:
        return os.path.join(self.workdir, "model_osv.joblib")

    @property
    def log_path(self) -> str:
        return os.path.join(self.workdir, "train_osv.log")


def _work(line):
    r = json.loads(line)
    try:
        text, struct = commit_features(r["files"])
    except Exception:
        text, struct = "", {}
    return r["sha"], r["repo"], r["label"], text, struct


def load(path, cache) -> FeatureCache:
    """Stream the jsonl file, extract features in parallel, drop duplicate commits."""
    if os.path.exists(cache):
        return pickle.load(open(cache, "rb"))
    seen, out = set(), []
    # os.cpu_count() can return None (unknown), so fall back to one process
    with open(path) as fh, mp.Pool(os.cpu_count() or 1) as pool:
        for sha, repo, label, text, struct in pool.imap(_work, fh, chunksize=4):
            if sha in seen:
                continue
            seen.add(sha)
            out.append((repo, label, text, struct))
    data: FeatureCache = {
        "y": np.array([o[1] for o in out]), 
        "groups": np.array([o[0] for o in out]),
        "text": [o[2] for o in out], 
        "struct": [o[3] for o in out]
    }

    pickle.dump(data, open(cache, "wb"))
    return data


def fit_models(text_tr: list[str], st_tr: list[StructFeatures], y_tr: np.ndarray) -> FittedModels:
    tf = TfidfVectorizer(token_pattern=r"\S+", lowercase=False, min_df=4, max_df=0.6, sublinear_tf=True,
                        max_features=200_000)
    dv = DictVectorizer()
    sc = MaxAbsScaler()
    Xt = tf.fit_transform(text_tr)
    Xs_raw = dv.fit_transform(st_tr)
    Xs = sc.fit_transform(Xs_raw)
    lr = LogisticRegression(C=2.0, class_weight="balanced", max_iter=3000, solver="liblinear")
    lr.fit(hstack([Xt, Xs]).tocsr(), y_tr) # type: ignore
    gb = HistGradientBoostingClassifier(max_depth=4, learning_rate=0.06, max_iter=250, l2_regularization=1.0,
                                        class_weight="balanced", random_state=0)
    gb.fit(Xs_raw.toarray(), y_tr) # type: ignore
    return {"tf": tf, "dv": dv, "sc": sc, "lr": lr, "gb": gb}


def report(
    model_name: str,
    true_labels: np.ndarray,
    scores: np.ndarray,
    security_prior: float
) -> None:
    roc_auc = roc_auc_score(true_labels, scores)
    pr_auc = average_precision_score(true_labels, scores)
    false_positive_rates, true_positive_rates, _ = roc_curve(true_labels, scores)
    line_parts = [f"{model_name:<22} AUC={roc_auc:.3f}  PR-AUC={pr_auc:.3f}"]
    for target_false_positive_rate in (0.01, 0.05, 0.10):
        # last point of the curve that stays within the allowed false-alarm rate
        point_index = np.searchsorted(false_positive_rates, target_false_positive_rate, side="right") - 1
        recall = true_positive_rates[point_index]
        # the floor avoids dividing by zero in the precision formula when there are no false alarms
        false_alarm_rate = max(false_positive_rates[point_index], 1e-9)
        precision = recall * security_prior / (recall * security_prior + false_alarm_rate * (1 - security_prior))
        line_parts.append(
            f"@FPR{int(target_false_positive_rate * 100)}%: recall={recall:.0%} "
            f"prec@{security_prior:.1%}prior={precision:.0%}"
        )
    print("  ".join(line_parts))


def choose_skip_threshold(true_labels: np.ndarray, scores: np.ndarray, target_recall: float) -> float:
    """The highest threshold that still catches at least target_recall of the fixes."""
    _, true_positive_rates, curve_thresholds = roc_curve(true_labels, scores, drop_intermediate=False)
    point_index = np.searchsorted(true_positive_rates, target_recall, side="left")
    return float(curve_thresholds[point_index])


def choose_f1_threshold(true_labels: np.ndarray, scores: np.ndarray) -> float:
    """The threshold with the best F1 on our dataset."""
    def f1_at(threshold: float) -> float:
        predicted_fix = scores >= threshold
        caught_fixes = (predicted_fix & (true_labels == 1)).sum()
        false_alarms = (predicted_fix & (true_labels == 0)).sum()
        missed_fixes = (~predicted_fix & (true_labels == 1)).sum()
        return 2 * caught_fixes / max(1, 2 * caught_fixes + false_alarms + missed_fixes)
    return float(max(np.linspace(0.2, 0.95, 151), key=f1_at))


def cross_validate(features: FeatureCache) -> ModelScores:
    """Score every commit with models that never saw its repo: split the repos into 5 folds, and score each fold
    with models trained on the other 4."""
    labels = features["y"]
    scores: ModelScores = {
        "text_model": np.zeros(len(labels)),
        "structure_model": np.zeros(len(labels)),
        "blended": np.zeros(len(labels)),
    }
    folds = GroupKFold(n_splits=5).split(np.zeros(len(labels)), labels, features["groups"])
    for fold, (train, test) in enumerate(folds, start=1):
        models = fit_models(
            [features["text"][i] for i in train],
            [features["struct"][i] for i in train],
            labels[train],
        )
        text_model_scores, structure_model_scores, blended_scores = predict(
            models,
            [features["text"][i] for i in test],
            [features["struct"][i] for i in test],
        )
        scores["text_model"][test] = text_model_scores
        scores["structure_model"][test] = structure_model_scores
        scores["blended"][test] = blended_scores
        print(f"  fold {fold}: AUC ens = {roc_auc_score(labels[test], blended_scores):.3f}", flush=True)
    return scores


def print_model_comparison(features: FeatureCache, scores: ModelScores, security_prior: float) -> None:
    """One line for each model, and one for the hand-written rules alone, which the models should beat."""
    labels = features["y"]
    rule_scores = np.array([struct.get("rule_total", 0.0) for struct in features["struct"]])
    print("\n=== repo-wise cross-validated results (unseen projects) ===")
    report("hand-written rules", labels, rule_scores, security_prior)
    report("text model (LR)", labels, scores["text_model"], security_prior)
    report("structure model (GB)", labels, scores["structure_model"], security_prior)
    report("ensemble", labels, scores["blended"], security_prior)


def print_threshold_table(true_labels: np.ndarray, scores: np.ndarray, f1_threshold: float,
                          security_prior: float) -> None:
    """What happens at several thresholds: how many fixes are caught, and how many ordinary commits come along."""
    print(f"\nthreshold   recall   false-alarm-rate   precision(on this mix)   "
          f"precision if {security_prior:.1%} are security")
    for threshold in (0.30, 0.40, f1_threshold, 0.55, 0.65, 0.80):
        predicted_fix = scores >= threshold
        caught_fixes = (predicted_fix & (true_labels == 1)).sum()
        false_alarms = (predicted_fix & (true_labels == 0)).sum()
        recall = caught_fixes / true_labels.sum()
        false_alarm_rate = false_alarms / (true_labels == 0).sum()
        precision_here = caught_fixes / max(1, caught_fixes + false_alarms)
        precision_in_real_life = recall * security_prior / (
            recall * security_prior + false_alarm_rate * (1 - security_prior))
        print(f"{threshold:>8.3f}   {recall:>5.0%}    {false_alarm_rate:>8.0%}           {precision_here:>8.0%}"
              f"                {precision_in_real_life:>8.0%}")


def print_skip_line_table(true_labels: np.ndarray, scores: np.ndarray, security_prior: float) -> None:
    """What each possible skip line costs, per 1,000 real commits: how many go to the stronger model, and how many
    fixes are lost."""
    real_fixes = 1000 * security_prior
    real_ordinary = 1000 - real_fixes
    print(f"\nskip line, per 1,000 real commits if {security_prior:.1%} are security:")
    print("recall   threshold   forwarded   fixes forwarded   ordinary forwarded   fixes lost")
    for target_recall in sorted({0.80, 0.86, 0.90, 0.95, SKIP_LINE_RECALL}):
        threshold = choose_skip_threshold(true_labels, scores, target_recall)
        forwarded = scores >= threshold
        recall = forwarded[true_labels == 1].mean()
        fixes_forwarded = real_fixes * recall
        ordinary_forwarded = real_ordinary * forwarded[true_labels == 0].mean()
        mark = "   <- skip line" if target_recall == SKIP_LINE_RECALL else ""
        print(f"{recall:>6.0%}   {threshold:>9.3f}   {fixes_forwarded + ordinary_forwarded:>9.0f}"
              f"   {fixes_forwarded:>15.1f}   {ordinary_forwarded:>18.0f}"
              f"   {real_fixes - fixes_forwarded:>10.1f}{mark}")


def print_top_words(models: FittedModels) -> None:
    """The words with the strongest weights in the text model, to see if they make sense."""
    words = np.array(models["tf"].get_feature_names_out())
    weights = models["lr"].coef_[0][:len(words)]
    lowest_first = np.argsort(weights)
    print("\nwords pushing towards SECURITY :", ", ".join(words[lowest_first[-25:][::-1]]))
    print("words pushing towards ORDINARY :", ", ".join(words[lowest_first[:15]]))


def train_model(settings: TrainSettings) -> None:
    """Measure the model with cross-validation, choose its thresholds, and then train it on all the commits and
    save it. Raises FileNotFoundError if there is no dataset."""
    warnings.filterwarnings("ignore")
    # which data and settings this run used, so two logs can be compared
    print(f"data: {settings.dataset_path}\nfamilies: {','.join(settings.families)}  prior: {settings.prior}")
    features = load(settings.dataset_path, settings.cache_path)
    features["text"] = [filter_text(text, settings.families) for text in features["text"]]
    labels = features["y"]
    print(f"{len(labels)} commits ({int(labels.sum())} security / {int((1 - labels).sum())} ordinary) "
          f"from {len(set(features['groups']))} repos")

    scores = cross_validate(features)
    print_model_comparison(features, scores, settings.prior)
    thresholds: Thresholds = {
        "skip": choose_skip_threshold(labels, scores["blended"], SKIP_LINE_RECALL),
        "binary": choose_f1_threshold(labels, scores["blended"]),
    }
    print("\nthresholds (from out-of-fold):", thresholds)
    print_threshold_table(labels, scores["blended"], thresholds["binary"], settings.prior)
    print_skip_line_table(labels, scores["blended"], settings.prior)

    models = fit_models(features["text"], features["struct"], labels)
    saved_model: SavedModel = {
        "models": models,
        "thresholds": thresholds,
        "n_train": len(labels),
        "prior": settings.prior,
        "families": settings.families,
    }
    save_model(settings.model_path, saved_model)
    print("saved", settings.model_path)
    print_top_words(models)
