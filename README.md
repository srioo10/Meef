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
./disassemble.sh sample.exe sample.asm             # objdump -d -M intel, addresses kept
./src/cd_frontend/meef_parser sample.asm out.json
```

Works on ELF and PE files, anything `objdump` can disassemble. `python3 meef.py` runs a folder of `.asm` files and updates `data/catalog.csv`.

## How it works

| Stage | File | Job |
|---|---|---|
| Lexer | `src/cd_frontend/lexer.l` | Tokenises objdump lines with start conditions: function headers, addresses, raw bytes, prefixed mnemonics (`rep stos`, `lock cmpxchg`), operands |
| Parser | `src/cd_frontend/parser.y` | Grammar over lines, with error recovery so one odd line never stops the run |
| CFG | `src/cd_frontend/cfg_builder.c` | Leaders = function start, in-function jump targets, instruction after a jump/ret. Edges for fallthrough, taken/not-taken, jumps. Indirect jumps are marked, never guessed |
| 3AC | `src/cd_frontend/ir_generator.c` | mov/arith/lea/cmp/test/jcc/call/push/pop/... become `a = b op c`, `if cc goto Bn`; anything else is kept verbatim |
| Behaviour | `src/cd_frontend/semantic_analyzer.c` | Flags from called API names only |

## Tests

```bash
make -C src/cd_frontend test
```

Checks the CFG of a hand-verified function, raw-bytes input, and that every instruction of `/bin/ls` is parsed with zero errors. Runs on every push.

## Limits

- Static only: nothing is executed.
- MSVC-style PE imports called through the IAT (`call [ds:0x40a0b4]`) show up as indirect calls, not API names, until import resolution lands.
- Jump tables (`jmp [rax*8+...]`) end a block with `indirect: true` and no guessed edges.
- The ML classifier in `data/models/` was trained on features from the old front end and needs retraining before its scores mean anything.

## Roadmap

- Android: a Dalvik/smali front end that emits the same IR, as the engine behind a scam-APK checker.
- PE import resolution with `pefile`, then retrain the classifier on a labelled set.

MIT licensed.
