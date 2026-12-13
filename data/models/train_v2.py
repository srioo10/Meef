#!/usr/bin/env python3
"""v2 classifier, as data/models/PREREG_v2.md says.

    python3 data/models/train_v2.py dev   V1_ROOT          # design grid, grouped CV on the v1 pool only
    python3 data/models/train_v2.py score V1_ROOT V2_ROOT  # train the one final config on v1, score v2 once

Each root holds features.csv (IR) and static.csv from build_dataset.py.
"""
import os

os.environ.setdefault("OMP_NUM_THREADS", "4")  # modest, laptop

import csv
import json
import sys
from pathlib import Path

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.metrics import f1_score
from sklearn.model_selection import GroupKFold, LeaveOneGroupOut

from train_model import baseline, scores

HERE = Path(__file__).parent
FINAL = ("both", "hgb", True)  # feature set, model, group-balanced weights: fixed before v2 is scored
MODELS = {
    "rf": lambda: RandomForestClassifier(n_estimators=100, max_depth=20, min_samples_split=5, min_samples_leaf=2,
                                         random_state=42),
    "hgb": lambda: HistGradientBoostingClassifier(random_state=0),
}


def load(dataset_csv, root):
    meta = {r["sha256"]: r for r in csv.DictReader(open(dataset_csv))}
    ir = {r.pop("sha256"): r for r in csv.DictReader(open(Path(root, "features.csv")))}
    st = {r.pop("sha256"): r for r in csv.DictReader(open(Path(root, "static.csv")))}
    assert meta.keys() == ir.keys() == st.keys(), "dataset and feature files list different files"
    hs = sorted(meta)
    irn, stn = list(next(iter(ir.values()))), list(next(iter(st.values())))
    XI = np.array([[float(ir[h][k]) for k in irn] for h in hs])
    XS = np.array([[float(st[h][k]) for k in stn] for h in hs])
    return {
        "X": {"ir": XI, "static": XS, "both": np.hstack([XI, XS])},
        "names": {"ir": irn, "static": stn, "both": irn + stn},
        "B": np.array([[np.log10(int(meta[h]["size"])), int(meta[h]["n_imports"])] for h in hs]),
        "y": np.array([meta[h]["label"] == "malicious" for h in hs], dtype=int),
        "g": np.array([meta[h]["group"] for h in hs]),
        "hashes": hs,
    }


def group_weights(y, g):
    """Every group counts the same, and both classes carry the same total weight."""
    w = np.array([1 / (g == G).sum() for G in g])
    for c in (0, 1):
        w[y == c] *= len(y) / 2 / w[y == c].sum()
    return w


def fit(feat, model, weighted, d, idx):
    m = MODELS[model]() if model else baseline()
    X = d["B"] if feat == "baseline" else d["X"][feat]
    kw = {"sample_weight": group_weights(d["y"][idx], d["g"][idx])} if weighted else {}
    return m.fit(X[idx], d["y"][idx], **kw)


def grouped_cv(feat, model, weighted, d):
    """Pooled out-of-fold F1 under leave-one-group-out, and 5-fold GroupKFold mean and sd."""
    X, y, g = d["X"].get(feat, d["B"]), d["y"], d["g"]
    oof = np.zeros(len(y), dtype=int)
    for tr, te in LeaveOneGroupOut().split(X, y, g):
        oof[te] = fit(feat, model, weighted, d, tr).predict(X[te])
    k5 = [f1_score(y[te], fit(feat, model, weighted, d, tr).predict(X[te])) for tr, te in GroupKFold(5).split(X, y, g)]
    return {"logo_f1": round(f1_score(y, oof), 3), "gkf5_f1_mean": round(float(np.mean(k5)), 3),
            "gkf5_f1_sd": round(float(np.std(k5)), 3)}


def dev(v1_root):
    d = load(HERE / "dataset.csv", v1_root)
    print("baseline", grouped_cv("baseline", None, False, d), flush=True)
    for feat in ("ir", "static", "both"):
        for model in MODELS:
            for weighted in (False, True):
                print(feat, model, f"w={int(weighted)}", grouped_cv(feat, model, weighted, d), flush=True)


def score(v1_root, v2_root):
    dev_d, test_d = load(HERE / "dataset.csv", v1_root), load(HERE / "dataset_v2.csv", v2_root)
    assert not set(dev_d["hashes"]) & set(test_d["hashes"]), "a file is in both v1 and v2"
    assert not set(dev_d["g"]) & set(test_d["g"]), "a group is in both v1 and v2"
    assert dev_d["names"] == test_d["names"], "feature columns differ between v1 and v2"
    every = np.arange(len(dev_d["y"]))
    feat, model, weighted = FINAL
    y = test_d["y"]

    clf = fit(feat, model, weighted, dev_d, every)
    pred = clf.predict(test_d["X"][feat])
    base_pred = fit("baseline", None, False, dev_d, every).predict(test_d["B"])
    test = {"model": scores(y, pred), "baseline": scores(y, base_pred)}
    ablation = {f: scores(y, fit(f, model, weighted, dev_d, every).predict(test_d["X"][f]))
                for f in ("ir", "static", "both")}
    per_group = {G: f"{int((pred[test_d['g'] == G] == y[test_d['g'] == G]).sum())}/{int((test_d['g'] == G).sum())}"
                 for G in sorted(set(test_d["g"]))}

    f1, base_f1 = test["model"]["f1"], test["baseline"]["f1"]
    report = {
        "prereg": "data/models/PREREG_v2.md",
        "final_config": {"features": feat, "model": model, "group_weights": weighted, "threshold": 0.5},
        "passed": bool(f1 >= 0.80 and f1 >= base_f1 + 0.05),
        "test_v2": test,
        "ablation_v2_descriptive": ablation,
        "per_group_correct_descriptive": per_group,
        "dev_grouped_cv": {"model": grouped_cv(feat, model, weighted, dev_d),
                           "baseline": grouped_cv("baseline", None, False, dev_d)},
        "n": {"train": len(every), "test": len(y), "test_benign": int((y == 0).sum()),
              "test_malicious": int((y == 1).sum())},
        "test_groups": sorted(set(test_d["g"])),
        "feature_names": dev_d["names"][feat],
        "sklearn": sklearn.__version__,
    }
    joblib.dump(clf, HERE / "malware_classifier_v2.pkl", compress=3)
    (HERE / "model_metadata_v2.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({k: v for k, v in report.items() if k != "feature_names"}, indent=2))


if __name__ == "__main__":
    if sys.argv[1:2] == ["dev"] and len(sys.argv) == 3:
        dev(sys.argv[2])
    elif sys.argv[1:2] == ["score"] and len(sys.argv) == 4:
        score(sys.argv[2], sys.argv[3])
    else:
        sys.exit(__doc__)
