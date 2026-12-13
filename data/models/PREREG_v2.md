# Classifier v2: pre-registration

Written on 2026-12-13, after the v1 failure (see `PREREG.md`) and before any v2 test file was downloaded. Append-only: later changes go under "Deviations" with the date and the reason.

## Why a v2

v1 failed. A random forest on the 38 Meef IR features scored F1 0.667 on held-out groups, and a logistic regression on file size and import count scored 0.847. Looking at v1 after the fact: 40 of the 45 benign test files were Python extension modules, the benign side had only 12 vendors, and the IR features look like they pick up compiler style more than behaviour. v2 adds standard static PE features next to the IR features and is judged on vendors and families that v1 never touched.

## Question

Does a model on the IR features plus standard static PE features beat the size + import-count baseline on benign vendors and malware families that were not in v1 at all?

## Dev pool (training and design only)

All 408 v1 files from `dataset.csv`, train and test alike. The v1 test groups (curl, python, ripgrep, Akira, LockBit, RustyStealer, Socks5Systemz, Tofsee) are burned as test groups and are only used here, for training and design.

## Design, done on the dev pool only

Features (fixed in this commit):

- **ir**: the 38 features from `extract_features.py`, unchanged.
- **static**: 42 features from `static_features.py` (pefile only): imported API counts in 10 categories (crypto, injection, process, network, registry, antidebug, dynamic loading, service, file enumeration, spying), import and DLL counts, imports by ordinal, exports, section count, max/mean/entry-point entropy, executable and writable+executable sections, non-standard section names, virtual/raw size ratio, overlay size and entropy, Authenticode signature present, resource count and share, version info, DLL/GUI flags, ASLR/NX/CFG flags, TLS, debug, relocation and Rich headers, UPX sections, and a packer sign (fewer than 20 imports with a section above entropy 7.0).
- **both**: ir + static, 80 features.

Grid, scored with `train_v2.py dev` (groups = vendor or family): pooled out-of-fold F1 under leave-one-group-out, and 5-fold `GroupKFold` mean +- sd. RF is the v1 configuration; HGB is `HistGradientBoostingClassifier(random_state=0)` with defaults; w=1 means group-balanced sample weights (each group weighs the same, both classes carry the same total).

| Features | Model | w | LOGO F1 | GroupKFold-5 F1 |
|---|---|---|---|---|
| baseline (size, imports) | logistic | 0 | 0.715 | 0.751 +- 0.044 |
| ir | rf | 0 | 0.725 | 0.745 +- 0.088 |
| ir | rf | 1 | 0.679 | 0.727 +- 0.107 |
| ir | hgb | 0 | 0.752 | 0.749 +- 0.091 |
| ir | hgb | 1 | 0.758 | 0.767 +- 0.061 |
| static | rf | 0 | 0.842 | 0.853 +- 0.060 |
| static | rf | 1 | 0.840 | 0.834 +- 0.067 |
| static | hgb | 0 | 0.866 | 0.866 +- 0.040 |
| static | hgb | 1 | 0.856 | 0.878 +- 0.062 |
| both | rf | 0 | 0.801 | 0.835 +- 0.067 |
| both | rf | 1 | 0.800 | 0.825 +- 0.082 |
| both | hgb | 0 | 0.858 | 0.869 +- 0.059 |
| both | hgb | 1 | 0.867 | 0.874 +- 0.044 |

**Final config (one, fixed here):** features = both, model = `HistGradientBoostingClassifier(random_state=0)`, group-balanced weights, threshold 0.5, trained on all 408 dev files. It has the best LOGO F1 and the smallest GroupKFold spread among the top rows. Its lead over static-only HGB is inside the noise, so the ablation below is what says whether the IR features help.

## v2 test set

Nothing below was downloaded when this file was committed. Choices were made from metadata only (MalwareBazaar `get_siginfo` counts, GitHub release listings, vendor download pages).

**Benign, 12 vendors, none in v1.** Official downloads only. Archives are unpacked with `7z x`; installers are not unpacked further and nothing is run. Every PE inside that passes the local filters counts.

| Group | Download |
|---|---|
| sysinternals | `SysinternalsSuite.zip` from download.sysinternals.com |
| keepassxc | `KeePassXC-2.8.0-x64.zip`, GitHub releases |
| neovim | `nvim-win64.zip` v0.13.0, GitHub releases |
| winmerge | `winmerge-2.16.60.2-x64-exe.zip` and `winmerge-2.16.60.2-exe.zip`, GitHub releases |
| audacity | `audacity-win-4.0.2-x86_64.7z`, GitHub releases |
| win32openssh | `OpenSSH-Win64.zip` and `OpenSSH-Win32.zip` 10.4.0.0p1-Preview, PowerShell/Win32-OpenSSH GitHub releases |
| x64dbg | `snapshot_2026-05-27_12-11.zip`, GitHub releases |
| sharkdp | bat 0.27.0, fd 10.5.2, hyperfine 2.0.0: the `x86_64-pc-windows-msvc` and `i686-pc-windows-msvc` zips, GitHub releases |
| systeminformer | `systeminformer-4.0.26241.138-bin.zip`, GitHub releases |
| golang | `go1.27.5.windows-amd64.zip` and `windows-386.zip` from go.dev |
| voidtools | `Everything-1.4.1.1032.x64.zip` and `.x86.zip` from voidtools.com |
| autohotkey | `ahk-v2.zip` from autohotkey.com |

Reserve, used only to replace a dropped vendor: rufus (`rufus-4.16.exe`, `rufus-4.16_x86.exe`, `rufus-4.16p.exe`, GitHub releases). A vendor is dropped if its download fails or fewer than 3 of its files pass the filters.

**Per-vendor cap: 12 files**, drawn with `random.Random(0)` from the sorted hash list (same code as v1, cap 40 -> 12), so no vendor can dominate the benign side the way Python did in v1.

**Malicious, 10 MalwareBazaar families, none in v1:** BlackCat, Hive, Conti, Dridex, TrickBot, Bumblebee, Pikabot, Havoc, SystemBC, RecordBreaker. These cover Rust (BlackCat), Go (Hive), C/C++ ransomware, banking trojans, loaders, a C2 framework and a proxy. Reserves, in order: PrivateLoader, AveMariaRAT, Loki. Left out on purpose: Latrodectus (same developers as IcedID, which is in the dev pool), BlackBasta and Royal (Conti lineage; Conti is in), Zegost (a Gh0st variant), Formbook, RemcosRAT and StrelaStealer (most samples are .NET or script loaders), and file infectors as in v1.

Selection per family, as in v1: `get_siginfo` (limit 1000), keep `file_type` exe or dll, `file_size` under 20 MB and no `.NET` in TrID, sort the hashes, shuffle with `random.Random(0)`, and download in that order until 12 pass the local filters, at most 60 tries. A family with fewer than 8 passing files after 60 tries is replaced by the next reserve. v2 needs at least 8 benign vendors and 8 families, or it is reported as not run.

**Local filters:** same as v1 (`build_dataset.py` `pe_info`), plus any SHA-256 already in `dataset.csv` is dropped. Pipeline failures (objdump, `pe_imports.py`, `meef_parser`, `static_features.py`) drop the file and are counted. Every v2 file is test; `build_dataset.py --v2` writes `dataset_v2.csv`.

## Metric, baseline and bar

- **Baseline:** same definition as v1. `LogisticRegression(max_iter=1000)` on standardised `[log10(file size), number of imported functions]`, trained on the same 408 dev files.
- **Primary:** precision, recall, F1 for the malicious class and the confusion matrix on the v2 test set at threshold 0.5. Scored once with `train_v2.py score`.
- **Pass** only if both hold on v2: model F1 >= 0.80, and model F1 >= baseline F1 + 0.05. Otherwise it is a failure and the README says so, next to v1. There is no v3 in this round.
- **Secondary:** the final config's grouped CV on the dev pool (LOGO and GroupKFold-5, as in the table above).
- **Descriptive only, never used to choose anything:** v2 test scores for the same HGB setup on ir only, static only and both, and per-group correct counts.

## Deviations

None yet.
