# Meef

[![test](https://github.com/srioo10/Meef/actions/workflows/test.yml/badge.svg)](https://github.com/srioo10/Meef/actions/workflows/test.yml)

A compiler-style front end for malware analysis. Meef reads x86/x64 disassembly, builds a real control-flow graph per function, lowers every instruction to three-address code, and writes it all out as JSON for rules and ML models to use.

```
binary ──objdump──► asm text ──flex lexer──► bison grammar ──► CFG builder ──► 3AC + JSON
```

## What it gives you

For this function (from `tests/loop_f.asm`):

```
400480: test edi,edi        400495: data16 cs nop ...   4004ac: add  edx,0x1
400482: jle  4004b4         4004a0: lea  ecx,[rax+rdx*1] 4004af: cmp  edi,edx
400484: mov  edx,0x0        4004a3: sub  eax,0x1        4004b1: jne  4004a0
400489: mov  eax,0x0        4004a6: test dl,0x1         4004b3: ret
40048e: nop  ...            4004a9: cmovne eax,ecx      4004b4: mov eax,0x0 / ret
```

Meef emits:

```json
{"id": "B0", "succs": ["B4", "B1"], "tac": ["flags = edi & edi", "if le goto B4"]},
{"id": "B1", "succs": ["B2"],       "tac": ["edx = 0x0", "eax = 0x0"]},
{"id": "B2", "succs": ["B2", "B3"], "tac": ["ecx = rax+rdx*1", "eax = eax - 0x1",
                                             "flags = dl & 0x1", "if ne: eax = ecx",
                                             "edx = edx + 0x1", "flags = edi - edx", "if ne goto B2"]},
{"id": "B3", "succs": [],           "tac": ["return"]},
{"id": "B4", "succs": [],           "tac": ["eax = 0x0", "return"]}
```

plus whole-file features: opcode counts, called APIs (`printf`, `CreateFileA`, ...), block and edge counts, cyclomatic complexity, and behaviour flags (network, file, registry, injection, crypto, persistence) derived from API names.

## Run it

```bash
sudo apt install gcc make flex bison binutils     # Fedora: sudo dnf install gcc make flex bison binutils
make -C src/cd_frontend                            # builds src/cd_frontend/meef_parser
pip install pefile                                 # PE import names
./disassemble.sh sample.exe sample.asm             # objdump -d -M intel, addresses kept, PE imports named
./src/cd_frontend/meef_parser sample.asm out.json
```

Works on ELF and PE files, anything `objdump` can disassemble. For a PE, `disassemble.sh` runs `pe_imports.py`, which reads the import table with `pefile` and tags every call or jump through an IAT slot (`call QWORD PTR [rip+0x10bfc]`, `call DWORD PTR ds:0x413c34`) and every call to a `jmp [IAT]` thunk with its `DLL!function` name. The parser then lists `MessageBoxA` among the APIs and writes `call USER32.dll!MessageBoxA` in the 3AC, the same way it handles `printf@plt` on ELF. `python3 meef.py` runs a folder of `.asm` files and updates `data/catalog.csv`.

## How it works

| Stage | File | Job |
|---|---|---|
| Imports | `pe_imports.py` | PE only: IAT slot address -> `DLL!function`, written into the asm as `<USER32.dll!MessageBoxA>` |
| Lexer | `src/cd_frontend/lexer.l` | Tokenises objdump lines with start conditions: function headers, addresses, raw bytes, prefixed mnemonics (`rep stos`, `lock cmpxchg`), operands |
| Parser | `src/cd_frontend/parser.y` | Grammar over lines, with error recovery so one odd line never stops the run |
| CFG | `src/cd_frontend/cfg_builder.c` | Leaders = function start, in-function jump targets, instruction after a jump/ret. Edges for fallthrough, taken/not-taken, jumps. Indirect jumps are marked, never guessed |
| 3AC | `src/cd_frontend/ir_generator.c` | mov/arith/lea/cmp/test/jcc/call/push/pop/... become `a = b op c`, `if cc goto Bn`; anything else is kept verbatim |
| Behaviour | `src/cd_frontend/semantic_analyzer.c` | Flags from called API names only |

## Tests

```bash
make -C src/cd_frontend test
```

Checks the CFG of a hand-verified function, raw-bytes input, that every instruction of `/bin/ls` is parsed with zero errors, and that a stripped 32- and 64-bit PE built with mingw (`tests/hello_pe.c`) comes out with `MessageBoxA`, `ExitProcess` and `puts` named. Runs on every push.

## Limits

- Static only: nothing is executed.
- PE import names cover calls and jumps that read an IAT slot directly, and calls to one-jump thunks. A slot first loaded into a register (`mov rax, [rip+...]; call rax`) or an API found with `GetProcAddress` stays an unnamed indirect call. A thunked import is counted once per call site plus once for the thunk itself.
- Jump tables (`jmp [rax*8+...]`) end a block with `indirect: true` and no guessed edges.
- The ML classifier does not work yet. See below.

## ML classifier: retrained, and it fails its bar

The old model was trained on features from the old fake parser, so it is gone. The retrain followed [`data/models/PREREG.md`](data/models/PREREG.md), written before any training: 408 native (non-.NET) x86/x64 PE files, 175 benign from 12 open-source vendors (7-Zip, curl, fzf, jq, NASM, Notepad++, PortableGit, PuTTY, Python, ripgrep, VLC, zstd) and 240 malicious from 20 MalwareBazaar families, minus 7 malware files `objdump` could not read. The split is by group, so no vendor or family is in both train and test. The held-out groups are curl, Python, ripgrep, Akira, LockBit, RustyStealer, Socks5Systemz and Tofsee.

| Held-out groups (105 files) | Precision | Recall | F1 | TN / FP / FN / TP |
|---|---|---|---|---|
| Random forest, 38 Meef IR features | 0.651 | 0.683 | **0.667** | 23 / 22 / 19 / 41 |
| Baseline: logistic regression on file size + import count | 0.862 | 0.833 | **0.847** | 37 / 8 / 10 / 50 |

The bar was F1 >= 0.80 and at least 0.05 above the baseline. The model misses both, and the two-feature baseline beats it. Grouped 5-fold CV over all files agrees: F1 0.745 +- 0.088 for the model against 0.750 +- 0.044 for the baseline. As it stands, the IR features add nothing over file size and import count.

The test set is narrow on the benign side: 40 of its 45 benign files are Python extension modules, and the model calls 22 of them malicious. It also misses most RustyStealer (3/12 right) and Akira (4/12). These are observations, not fixes. The model was not tuned on the test set, and any next attempt needs a new pre-registration. `data/models/dataset.csv` lists every file by SHA-256 with its label, group and split. `build_dataset.py` rebuilds the features from a sample folder, `train_model.py` reruns the scoring and `predict.py` scores one file and prints this verdict with it.

## Roadmap

- Android: a Dalvik/smali front end that emits the same IR, as the engine behind a scam-APK checker.
- Classifier features that use the IR itself (API names, per-function CFG shapes) instead of whole-file counts, under a new pre-registration.

MIT licensed.
