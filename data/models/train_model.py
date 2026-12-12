#!/usr/bin/env python3
"""Train and score the classifier exactly as data/models/PREREG.md says. No tuning.

    python3 data/models/train_model.py /path/to/meef_data/features.csv
"""
import csv
import json
import sys
from pathlib import Path

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix, precision_recall_fscore_support
from sklearn.model_selection import GroupKFold
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

HERE = Path(__file__).parent


def model():
    return RandomForestClassifier(n_estimators=100, max_depth=20, min_samples_split=5, min_samples_leaf=2,
                                  random_state=42)


def baseline():
    return make_pipeline(StandardScaler(), LogisticRegression(max_iter=1000))


def scores(y, p):
    pr, rc, f1, _ = precision_recall_fscore_support(y, p, average="binary", zero_division=0)
    tn, fp, fn, tp = confusion_matrix(y, p, labels=[0, 1]).ravel()
    return {"precision": round(pr, 3), "recall": round(rc, 3), "f1": round(f1, 3),
            "confusion": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)}}


def main(features_csv):
    meta = {r["sha256"]: r for r in csv.DictReader(open(HERE / "dataset.csv"))}
    feats = {r.pop("sha256"): r for r in csv.DictReader(open(features_csv))}
    assert feats.keys() == meta.keys(), "features.csv and dataset.csv list different files"
    hashes = sorted(meta)
    names = list(next(iter(feats.values())))
    X = np.array([[float(feats[h][k]) for k in names] for h in hashes])
    B = np.array([[np.log10(int(meta[h]["size"])), int(meta[h]["n_imports"])] for h in hashes])
    y = np.array([meta[h]["label"] == "malicious" for h in hashes], dtype=int)
    groups = np.array([meta[h]["group"] for h in hashes])
    test = np.array([meta[h]["split"] == "test" for h in hashes])
    assert not set(groups[test]) & set(groups[~test]), "a group is on both sides of the split"

    clf = model().fit(X[~test], y[~test])
    base = baseline().fit(B[~test], y[~test])
    held_out = {"model": scores(y[test], clf.predict(X[test])), "baseline": scores(y[test], base.predict(B[test]))}

    cv = {"model": [], "baseline": []}
    for tr, te in GroupKFold(n_splits=5).split(X, y, groups):
        cv["model"].append(scores(y[te], model().fit(X[tr], y[tr]).predict(X[te]))["f1"])
        cv["baseline"].append(scores(y[te], baseline().fit(B[tr], y[tr]).predict(B[te]))["f1"])
    cv = {k: {"f1_mean": round(float(np.mean(v)), 3), "f1_sd": round(float(np.std(v)), 3), "folds": v}
          for k, v in cv.items()}

    f1, base_f1 = held_out["model"]["f1"], held_out["baseline"]["f1"]
    report = {
        "prereg": "data/models/PREREG.md",
        "passed": bool(f1 >= 0.80 and f1 >= base_f1 + 0.05),
        "test": held_out,
        "group_cv": cv,
        "n": {"train": int((~test).sum()), "test": int(test.sum()),
              "test_benign": int((test & (y == 0)).sum()), "test_malicious": int((test & (y == 1)).sum())},
        "test_groups": sorted(set(groups[test])),
        "feature_names": names,
        "sklearn": sklearn.__version__,
    }
    joblib.dump(clf, HERE / "malware_classifier.pkl", compress=3)
    (HERE / "model_metadata.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({k: report[k] for k in ("passed", "test", "group_cv", "n", "test_groups")}, indent=2))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
