"""
train_model.py - train + honestly evaluate the silent-security-fix classifier.

    python train_model.py                     # research/osv_run/dataset_osv.jsonl -> research/osv_run/model_osv.joblib
    python train_model.py --workdir my_run    # the same file names, in another folder
    python train_model.py --log               # also save everything printed to research/osv_run/train_osv.log

Evaluation = 5-fold GroupKFold BY REPOSITORY: the model is always tested on projects it
has never seen (otherwise it would just memorise project-specific vocabulary).
Reported: ROC-AUC, PR-AUC, recall at fixed false-positive rates, and the precision you
should expect in real life, where security commits are rare (prior given by --prior).
"""
from __future__ import annotations

import argparse
import json
import multiprocessing as mp
import os
import pickle
import sys
import warnings

import joblib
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
from model_types import FittedModels, Thresholds
from my_logger import start_logging

warnings.filterwarnings("ignore")


W_LR = 0.85      # weight of the text model in the final blend (chosen by cross-validation)
# share of the fixes that must be forwarded to the stronger model. A higher value loses fewer fixes, but forwards
# more ordinary commits
SKIP_LINE_RECALL = 0.86
# research/osv_run: default folder for all inputs and outputs (the same as run_osv_pipeline.py). Found from
# this file's location, so it does not depend on the folder the command is run from
DEFAULT_WORKDIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "osv_run")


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


def predict(
    m: FittedModels,
    text: list[str],
    struct: list[StructFeatures]
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    Xt = m["tf"].transform(text)
    Xs_raw = m["dv"].transform(struct) # type: ignore
    p_lr = m["lr"].predict_proba(hstack([Xt, m["sc"].transform(Xs_raw)]).tocsr())[:, 1] # type: ignore
    p_gb = m["gb"].predict_proba(Xs_raw.toarray())[:, 1] # type: ignore
    return p_lr, p_gb, W_LR * p_lr + (1 - W_LR) * p_gb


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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--workdir", default=DEFAULT_WORKDIR,
                    help="folder for all inputs and outputs (default: research/osv_run, as in run_osv_pipeline.py)")
    ap.add_argument("--data", default=None, help="the dataset (default: <workdir>/dataset_osv.jsonl)")
    ap.add_argument("--cache", default=None,
                    help="feature cache, reused without checking (default: <workdir>/features_osv.pkl)")
    ap.add_argument("--out", default=None, help="the trained model (default: <workdir>/model_osv.joblib)")
    ap.add_argument("--prior", type=float, default=0.02, help="assumed share of security commits in real traffic")
    ap.add_argument("--families", default=",".join(LEGACY_FAMILIES),
                    help="feature families to train on (base,calls,ast,ctx,path); default = the best measured: base,path")
    ap.add_argument("--log", nargs="?", const="", default=None, metavar="PATH",
                    help="also copy the printed output to a log file; without PATH: <workdir>/train_osv.log "
                         "(overwritten on every run)")
    a = ap.parse_args()
    # paths not given on the command line go into the work folder
    a.data = a.data or os.path.join(a.workdir, "dataset_osv.jsonl")
    a.cache = a.cache or os.path.join(a.workdir, "features_osv.pkl")
    a.out = a.out or os.path.join(a.workdir, "model_osv.joblib")
    # "" = --log was given without a path -> use the default name
    if a.log == "":
        a.log = os.path.join(a.workdir, "train_osv.log")
    if a.log:
        start_logging(a.log)
    fams = tuple(a.families.split(","))
    # which data and settings this run used, so two logs can be compared
    print(f"data: {a.data}\nfamilies: {','.join(fams)}  prior: {a.prior}")

    features : FeatureCache = load(a.data, a.cache)
    features["text"] = [filter_text(t, fams) for t in features["text"]]
    y : np.ndarray = features["y"]
    groups : np.ndarray = features["groups"]
    print(f"{len(y)} commits ({int(y.sum())} security / {int((1-y).sum())} ordinary) from {len(set(groups))} repos")
    oof = {k: np.zeros(len(y)) for k in ("lr", "gb", "ens")}

    for fold, (train, test) in enumerate(GroupKFold(n_splits=5).split(np.zeros(len(y)), y, groups)):
        m : FittedModels = fit_models(
            [features["text"][i] for i in train], 
            [features["struct"][i] for i in train], 
            y[train]
        )

        p_lr, p_gb, p = predict(
            m,
            [features["text"][i] for i in test],
            [features["struct"][i] for i in test]
        )
        
        oof["lr"][test], oof["gb"][test], oof["ens"][test] = p_lr, p_gb, p
        print(f"  fold {fold+1}: AUC ens = {roc_auc_score(y[test], p):.3f}", flush=True)

    baseline = np.array([s.get("rule_total", 0.0) for s in features["struct"]])
    print("\n=== repo-wise cross-validated results (unseen projects) ===")
    report("hand-written rules", y, baseline, a.prior)
    report("text model (LR)", y, oof["lr"], a.prior)
    report("structure model (GB)", y, oof["gb"], a.prior)
    report("ensemble", y, oof["ens"], a.prior)

    ts = np.linspace(0.2, 0.95, 151)
    def f1_at(t):
        pred = oof["ens"] >= t
        tp = (pred & (y == 1)).sum(); fp = (pred & (y == 0)).sum(); fn = ((~pred) & (y == 1)).sum()
        return 2 * tp / max(1, 2 * tp + fp + fn)
    thresholds: Thresholds = {
        "skip": choose_skip_threshold(y, oof["ens"], SKIP_LINE_RECALL),
        "binary": float(max(ts, key=f1_at)),
    }
    print("\nthresholds (from out-of-fold):", thresholds)
    print(f"\nthreshold   recall   false-alarm-rate   precision(on this mix)   precision if {a.prior:.1%} are security")
    for t in (0.30, 0.40, thresholds["binary"], 0.55, 0.65, 0.80):
        pred = oof["ens"] >= t
        tp = (pred & (y == 1)).sum(); fp = (pred & (y == 0)).sum()
        rec, fpr_ = tp / y.sum(), fp / (y == 0).sum()
        print(f"{t:>8.3f}   {rec:>5.0%}    {fpr_:>8.0%}           {tp / max(1, tp + fp):>8.0%}"
              f"                {rec * a.prior / (rec * a.prior + fpr_ * (1 - a.prior)):>8.0%}")

    m = fit_models(features["text"], features["struct"], y)
    joblib.dump({"models": m, "thresholds": thresholds, "n_train": int(len(y)), "prior": a.prior,
                 "families": fams}, a.out)
    print("saved", a.out)

    # most informative words, for sanity
    names = np.array(m["tf"].get_feature_names_out())
    w = m["lr"].coef_[0][:len(names)]
    top = np.argsort(w)
    print("\nwords pushing towards SECURITY :", ", ".join(names[top[-25:][::-1]]))
    print("words pushing towards ORDINARY :", ", ".join(names[top[:15]]))


if __name__ == "__main__":
    main()
