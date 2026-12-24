# How Meef works

| Stage | File | Job |
|---|---|---|
| Imports | `pe_imports.py` | PE only: IAT slot address -> `DLL!function`, written into the asm as `<USER32.dll!MessageBoxA>` |
| Lexer | `src/cd_frontend/lexer.l` | Tokenises objdump lines with start conditions: function headers, addresses, raw bytes, prefixed mnemonics (`rep stos`, `lock cmpxchg`), operands |
| Parser | `src/cd_frontend/parser.y` | Grammar over lines, with error recovery so one odd line never stops the run |
| CFG | `src/cd_frontend/cfg_builder.c` | Leaders = function start, in-function jump targets, instruction after a jump/ret. Edges for fallthrough, taken/not-taken, jumps. Indirect jumps are marked, never guessed |
| 3AC | `src/cd_frontend/ir_generator.c` | mov/arith/lea/cmp/test/jcc/call/push/pop/... become `a = b op c`, `if cc goto Bn`; anything else is kept verbatim |
| Behaviour | `src/cd_frontend/semantic_analyzer.c` | Flags from called API names |
| Tricks | `tricks.py` | Finds the loops in the CFG, follows loaded, XORed and rotated values through the 3AC, and puts stack strings back together |

## What comes out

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

## Getting the JSON yourself

```bash
./disassemble.sh sample.exe sample.asm             # objdump, with addresses kept and Windows imports named
./src/cd_frontend/meef_parser sample.asm out.json
```

## Windows programs

Works on ELF and PE files, anything `objdump` can disassemble. For a PE, `disassemble.sh` runs `pe_imports.py`, which reads the import table with `pefile` and tags every call or jump through an IAT slot (`call QWORD PTR [rip+0x10bfc]`, `call DWORD PTR ds:0x413c34`) and every call to a `jmp [IAT]` thunk with its `DLL!function` name. The parser then lists `MessageBoxA` among the APIs and writes `call USER32.dll!MessageBoxA` in the 3AC, the same way it handles `printf@plt` on ELF.

`python3 meef.py` finds the `.asm` files under `samples/`, asks which to parse, writes the JSON to `output/ir_results/` and logs each one in `data/catalog.csv`.

## How the tricks were tested

All seven are found in the test program at `-O0`, `-O1`, `-O2`, `-O3`, `-Os` and in builds for newer CPUs, where the loops use AVX. On 250 random programs under 600 KB from `/usr/bin`, PEB, debugger, syscall and hash findings: none. One was flagged for clock reads (turbostat, which does measure the CPU) and 16 for decode loops, which is real XOR code like the HMAC key padding (0x36, 0x5c) in ssh-add and grub2-mkimage.

## Tests

```bash
make -C src/cd_frontend test
```

Checks the CFG of a hand-verified function, raw-bytes input, that every instruction of `/bin/ls` is parsed with zero errors, and that a stripped 32- and 64-bit PE built with mingw (`tests/hello_pe.c`) comes out with `MessageBoxA`, `ExitProcess` and `puts` named. CI runs it on every push, then builds a small PE with mingw and runs `predict.py` on it.

## Limits

- Static only: nothing is executed.
- PE import names cover calls and jumps that read an IAT slot directly, and calls to one-jump thunks. A slot first loaded into a register (`mov rax, [rip+...]; call rax`) or an API found with `GetProcAddress` stays an unnamed indirect call. A thunked import is counted once per call site plus once for the thunk itself.
- Jump tables (`jmp [rax*8+...]`) end a block with `indirect: true` and no guessed edges.
- There is no working malware classifier here, only the two recorded tries below.
