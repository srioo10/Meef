# Classifier retrain: pre-registration

Written on 2026-12-12, before any features were extracted or any model was trained on this data. Append-only: later changes go under "Deviations" at the end, with the date and the reason.

## Question

Do the 38 whole-file features that `extract_features.py` reads from Meef's IR (behaviour flags, CFG size and complexity, API counts, opcode counts) separate malicious Windows PE files from benign ones, for malware families and software vendors the model has never seen? And do they beat a trivial model that only knows the file size and the number of imports?

## Dataset

Static only. No sample is ever executed, emulated or run under Wine. Samples live outside the repo, with the executable bit cleared. The repo holds only `dataset.csv`: SHA-256, label, group and descriptive columns.

**Benign.** Official release downloads of open-source Windows software, 12 vendors (group = vendor):

| Group | Download |
|---|---|
| 7zip | `7z2301-extra.7z` and `7z2301-x64.exe` from 7-zip.org (installer unpacked with 7z, not run) |
| curl | `win64-mingw.zip` from curl.se/windows |
| fzf | `fzf-0.75.0-windows_amd64.zip` from GitHub releases |
| jq | `jq-windows-amd64.exe`, `jq-windows-i386.exe`, jq 1.8.2 |
| nasm | `nasm-2.16.03-win64.zip` from nasm.us |
| notepadpp | `npp.8.9.9.1.portable.zip` and `.portable.x64.zip` |
| portablegit | `PortableGit-2.56.1.2-64-bit.7z.exe` (7z self-extractor, unpacked with 7z) |
| putty | `latest/w64/putty.zip` and `latest/w32/putty.zip` from the.earth.li |
| python | `python-3.13.11-embed-amd64.zip` and `-embed-win32.zip` from python.org |
| ripgrep | `ripgrep-16.0.0-i686-pc-windows-msvc.zip`, `-x86_64-pc-windows-gnu.zip` |
| vlc | `vlc-3.0.21-win64.7z` from get.videolan.org |
| zstd | `zstd-v1.6.0-win32.zip`, `-win64.zip` |

**Malicious.** MalwareBazaar, 20 families (group = MalwareBazaar `signature`): Akira, Amadey, CobaltStrike, DarkGate, Emotet, Gh0stRAT, Glupteba, Gozi, GuLoader, IcedID, LockBit, LummaStealer, Phorpiex, Rhadamanthys, RustyStealer, Sliver, Socks5Systemz, Stealc, Tofsee, Vidar. These cover C/C++ (MSVC and MinGW), Delphi, Go, Rust and NSIS droppers. File infectors (Sality, Neshta, Expiro, Ramnit, Virut, Floxif) are left out because an infected file is a benign program with a payload stitched in, which muddies the label. Selection is metadata-first: `get_siginfo` (limit 1000) per family, keep `file_type` exe or dll, `file_size` under 20 MB and no `.NET` in TrID. Candidates are shuffled with `random.Random(0)` and downloaded in that order until 12 per family pass the local filters below.

**Local filters, both classes.** The file must parse with `pefile`, have machine type i386 or AMD64, and have no CLR (.NET) directory, since a .NET assembly has almost no native code for Meef to read. It must be at most 20 MB and not a duplicate SHA-256. A hash that shows up in both classes is dropped from both. Benign vendors are capped at 40 files each, drawn with `random.Random(0)` from the sorted list of hashes, so PortableGit and VLC cannot fill the benign side alone.

**Pipeline failures.** A file is dropped before the split, and counted in the report, when `objdump`, `pe_imports.py` or `meef_parser` fails or runs past 300 s.

## Split

Grouped, so no vendor or family is in both train and test. Within each class, the sorted group names are shuffled with `random.Random(0)`, and groups go to the test set in that order until the test set holds at least 25% of that class's files. Everything else is training data. The split is written into `dataset.csv` before training.

## Model and baseline

- **Model:** `RandomForestClassifier(n_estimators=100, max_depth=20, min_samples_split=5, min_samples_leaf=2, random_state=42)` on the 38 features from `extract_features.py`, unchanged from the old training script. No hyperparameter search.
- **Baseline:** `LogisticRegression(max_iter=1000)` on standardised `[log10(file size), number of imported functions]`.

## Metric and pass bar

Primary: precision, recall and F1 for the malicious class, plus the confusion matrix, on the held-out groups at a 0.5 threshold. The test set is scored once.

The retrain **passes** only if both hold on the held-out groups:

1. model F1 >= 0.80
2. model F1 >= baseline F1 + 0.05

Otherwise the README reports it as a failure, with the numbers.

Secondary, for spread only and never used to choose anything: 5-fold `GroupKFold` over all files, mean and standard deviation of F1 for the model and the baseline.

## Deviations

None yet.

## Result (2026-12-12)

Scored once. 408 files after filters (175 benign, 233 malicious kept of 240; 7 dropped because `objdump` failed on malformed headers: 1 Emotet, 1 Gh0stRAT, 2 IcedID, 3 Vidar). Held-out groups: curl, python, ripgrep, Akira, LockBit, RustyStealer, Socks5Systemz, Tofsee (45 benign, 60 malicious).

- Model: precision 0.651, recall 0.683, F1 0.667 (TN 23, FP 22, FN 19, TP 41)
- Baseline: precision 0.862, recall 0.833, F1 0.847 (TN 37, FP 8, FN 10, TP 50)
- Grouped 5-fold CV F1: model 0.745 +- 0.088, baseline 0.750 +- 0.044

**Fail** on both conditions: F1 below 0.80, and below the baseline.
