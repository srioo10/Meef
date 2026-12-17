# The malware classifier: two pre-registered tries, both fail

## v1

The old model was trained on features from the old fake parser, so it is gone. The retrain followed [`data/models/PREREG.md`](../data/models/PREREG.md), written before any training: 408 native (non-.NET) x86/x64 PE files, 175 benign from 12 open-source vendors (7-Zip, curl, fzf, jq, NASM, Notepad++, PortableGit, PuTTY, Python, ripgrep, VLC, zstd) and 240 malicious from 20 MalwareBazaar families, minus 7 malware files `objdump` could not read. The split is by group, so no vendor or family is in both train and test. The held-out groups are curl, Python, ripgrep, Akira, LockBit, RustyStealer, Socks5Systemz and Tofsee.

| Held-out groups (105 files) | Precision | Recall | F1 | TN / FP / FN / TP |
|---|---|---|---|---|
| Random forest, 38 Meef IR features | 0.651 | 0.683 | **0.667** | 23 / 22 / 19 / 41 |
| Baseline: logistic regression on file size + import count | 0.862 | 0.833 | **0.847** | 37 / 8 / 10 / 50 |

The bar was F1 >= 0.80 and at least 0.05 above the baseline. The model misses both, and the two-feature baseline beats it. Grouped 5-fold CV over all files agrees: F1 0.745 +- 0.088 for the model against 0.750 +- 0.044 for the baseline. As it stands, the IR features add nothing over file size and import count.

The test set is narrow on the benign side: 40 of its 45 benign files are Python extension modules, and the model calls 22 of them malicious. It also misses most RustyStealer (3/12 right) and Akira (4/12). These are observations, not fixes. The model was not tuned on the test set, and any next attempt needs a new pre-registration. `data/models/dataset.csv` lists every file by SHA-256 with its label, group and split. `build_dataset.py` rebuilds the features from a sample folder, `train_model.py` reruns the scoring and `predict.py` scores one file and prints this verdict with it.

## v2

v2 followed [`data/models/PREREG_v2.md`](../data/models/PREREG_v2.md), committed before any v2 test file was downloaded. It adds 42 standard static PE features (imported API categories, section entropy, overlay, resources, signature, header flags, packer signs) to the 38 IR features and trains gradient boosting with every group weighted the same. The design was picked by grouped CV on the 408 v1 files alone, where it looked good: F1 0.867 leave-one-group-out against 0.715 for the baseline.

The test set is all new: 10 benign vendors (Audacity, Go, KeePassXC, Neovim, sharkdp's bat/fd/hyperfine, Sysinternals, System Informer, Win32-OpenSSH, WinMerge, x64dbg; at most 12 files each) and 10 malware families (BlackCat, Bumblebee, Conti, Dridex, Havoc, Hive, Pikabot, RecordBreaker, SystemBC, TrickBot), 223 files in all. Two planned vendors and the reserve had too few files and were dropped by the pre-registered rule, and `objdump` could not read 10 of the 12 Dridex files.

| v2 test groups (223 files) | Precision | Recall | F1 | TN / FP / FN / TP |
|---|---|---|---|---|
| Gradient boosting, IR + static features | 0.676 | 0.844 | **0.751** | 70 / 44 / 17 / 92 |
| Baseline: logistic regression on file size + import count | 0.664 | 0.761 | **0.709** | 72 / 42 / 26 / 83 |

It fails again. F1 0.751 is under 0.80, and the 0.042 lead over the baseline is short of the 0.05 the bar asks for. The gap between 0.867 in CV and 0.751 here shows how much the v1 pool flattered any design picked on it.

Two things stand out, both descriptive. The IR features don't help: on the same test set, static features alone score F1 0.759, both together 0.751, and IR alone 0.656. And most errors are false alarms on legitimate tools that look suspicious from the outside: Sysinternals (10 of 12 flagged), Neovim (9 of 12), Go (7 of 12). Per the pre-registration there is no v3 in this round. `dataset_v2.csv` lists the test files, `static_features.py` computes the new features and `train_v2.py` reruns the design grid and the scoring. `predict.py` still uses the v1 model.

## Scoring one file

`predict.py` uses the v1 model, which fails its bar:

```
$ python3 data/models/predict.py sample.exe
malicious probability: 0.31
held-out F1 0.667 vs baseline 0.847, pre-registered bar FAILED (data/models/PREREG.md)
```
