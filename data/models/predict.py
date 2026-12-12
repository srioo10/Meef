#!/usr/bin/env python3
"""Score one PE with the trained classifier. Static only: the file is disassembled, never run.

    python3 data/models/predict.py sample.exe
"""
import json
import sys
from pathlib import Path

import joblib

from extract_features import ir_features, ir_for

HERE = Path(__file__).parent

if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    meta = json.loads((HERE / "model_metadata.json").read_text())
    clf = joblib.load(HERE / "malware_classifier.pkl")
    f = ir_features(ir_for(sys.argv[1]))
    p = clf.predict_proba([[f[k] for k in meta["feature_names"]]])[0][1]
    print(f"malicious probability: {p:.2f}")
    print(f"held-out F1 {meta['test']['model']['f1']} vs baseline {meta['test']['baseline']['f1']}, "
          f"pre-registered bar {'passed' if meta['passed'] else 'FAILED'} (data/models/PREREG.md)")
