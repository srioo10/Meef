#!/bin/bash
# Frontend tests: known CFG on a hand-checked function, raw-bytes input, full coverage on a real binary,
# and PE imports named through the IAT (needs mingw and pefile; MINGW64/MINGW32/PY override the tools).
set -euo pipefail
cd "$(dirname "$0")"
P=../src/cd_frontend/meef_parser
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT

$P loop_f.asm "$T/f.json" >/dev/null
$P loop_main_rawbytes.asm "$T/main.json" >/dev/null
printf '0000000000401000 <f>:\n  401000:\tret' > "$T/nonl.asm"   # no final newline
$P "$T/nonl.asm" "$T/nonl.json" >/dev/null
objdump -d -M intel --no-show-raw-insn -w /bin/ls > "$T/ls.asm"
$P "$T/ls.asm" "$T/ls.json" >/dev/null 2>"$T/ls.err"

python3 -I - "$T" <<'PY'
import json, sys, re
T = sys.argv[1]
f = json.load(open(f"{T}/f.json"))
cfg = f["cfg"]
assert (cfg["num_blocks"], cfg["num_edges"], cfg["cyclomatic_complexity"]) == (5, 5, 3), cfg
b = {x["id"]: x for x in f["functions"][0]["blocks"]}
assert b["B0"]["succs"] == ["B4", "B1"] and b["B2"]["succs"] == ["B2", "B3"], b
assert b["B2"]["tac"][-1] == "if ne goto B2"

m = json.load(open(f"{T}/main.json"))
assert sum(o["count"] for o in m["opcodes"]) == 9, m["opcodes"]
assert {a["name"] for a in m["apis"]} == {"f", "printf"}, m["apis"]
assert m["functions"][0]["blocks"][0]["tac"][1] == "call f"

assert json.load(open(f"{T}/nonl.json"))["opcodes"] == [{"name": "RET", "count": 1}]

ls = json.load(open(f"{T}/ls.json"))
want = sum(1 for l in open(f"{T}/ls.asm") if re.match(r"^\s+[0-9a-f]+:\t", l))
got = sum(o["count"] for o in ls["opcodes"])
assert got == want, (got, want)
assert open(f"{T}/ls.err").read() == "", "parse errors on /bin/ls"
print(f"ok: f cfg, raw bytes, /bin/ls {got}/{want} instructions, {ls['cfg']['num_blocks']} blocks")
PY

# Names come from the sample: bytes that are not UTF-8 must still give valid JSON.
printf '0000000000401000 <f\377x>:\n  401000:\tcall 401010 <ab\377cdef>\n  401005:\tret\n' > "$T/bin.asm"
$P "$T/bin.asm" "$T/bin.json" >/dev/null
python3 -I -c 'import json,sys; json.load(open(sys.argv[1], encoding="utf-8"))' "$T/bin.json"
if ${PY:-python3} -c 'import pefile' 2>/dev/null; then
  ${PY:-python3} -I - <<'PY'
import sys; sys.path.insert(0, "..")
import pe_imports
assert pe_imports.iat_map("/bin/ls") == {}                     # not a PE: no names, no crash
name = pe_imports.clean(b"Foo\n00401000 <X>:+1!y")
assert "\n" not in name and not set("<>+!") & set(name), name
print("ok: non-PE input, hostile import names")
PY
fi
echo "ok: bytes that are not UTF-8"

for o in O0 O1 O2 O3 Os; do gcc -$o -w tricks.c -o "$T/tricks_$o"; done
for v in v3 v4; do for o in O1 O2 O3; do gcc -$o -march=x86-64-$v -w tricks.c -o "$T/tricks_$v$o"; done; done      # newer CPUs rotate with rorx and decode 32 or 64 bytes at once
gcc -O2 -s tricks.c -w -o "$T/stripped"                          # no names at all: only the code is left to go by
python3 -I ../tricks.py --json "$T"/tricks_* "$T/stripped" /bin/ls > "$T/tricks.json"
python3 -I - "$T" <<'PY'
import json, sys
got = json.load(open(f"{sys.argv[1]}/tricks.json")); plain = got.pop("/bin/ls")
want = {("decode-loop", "unxor"), ("decode-loop", "fixed"), ("hash-loop", "ror13"), ("peb", "peb"), ("raw-syscall", "direct"), ("timing-check", "slow"), ("stack-string", "stackstr"), ("debugger-check", "dbg")}
for f, found in got.items():
    have = {(t["trick"], t["function"]) for t in found}
    if f.endswith("stripped"): assert {k for k, _ in have} == {k for k, _ in want}, have
    elif not want <= have: import subprocess; sys.exit(f"{f}: missed {want - have}\n" + "".join(subprocess.run(["objdump", "-d", "-M", "intel", "-w", "--no-show-raw-insn", f"--disassemble={n}", f], capture_output=True, text=True).stdout for _, n in want - have))
    else: assert want <= have and not {n for _, n in have} & {"djb", "use", "main"}, (f, want ^ have)
    assert any(t["detail"] == "'cmd.exe /c'" for t in found) and any(t["detail"] == "number 0x18" for t in found), found
assert not {t["trick"] for t in plain} & {"peb", "raw-syscall", "hash-loop", "timing-check", "debugger-check"}, plain
print(f"ok: 7 tricks found in {len(got)} builds, stripped too")
PY

MINGW64=${MINGW64:-x86_64-w64-mingw32-gcc}; MINGW32=${MINGW32:-i686-w64-mingw32-gcc}; PY=${PY:-python3}
if command -v ${MINGW64%% *} >/dev/null && command -v ${MINGW32%% *} >/dev/null && $PY -c 'import pefile' 2>/dev/null; then
  for bits in 64 32; do
    cc=MINGW$bits; ${!cc} -O2 -s hello_pe.c -luser32 -o "$T/pe.exe" 2>/dev/null   # -s: no symbols, so names can only come from the IAT
    objdump -d -M intel --no-show-raw-insn -w "$T/pe.exe" > "$T/pe.asm"
    $PY -I ../pe_imports.py "$T/pe.exe" "$T/pe.asm"
    $P "$T/pe.asm" "$T/pe.json" >/dev/null 2>"$T/pe.err"
    python3 -I - "$T" $bits <<'PY'
import json, sys
T = sys.argv[1]
pe = json.load(open(f"{T}/pe.json"))
apis = {a["name"] for a in pe["apis"]}
assert {"MessageBoxA", "ExitProcess", "puts"} <= apis, sorted(apis)
tac = [t.lower() for f in pe["functions"] for b in f["blocks"] for t in b["tac"]]
assert "call user32.dll!messageboxa" in tac and "call kernel32.dll!exitprocess" in tac
assert open(f"{T}/pe.err").read() == "", "parse errors on PE"
print(f"ok: {sys.argv[2]}-bit PE, IAT calls named, {len(apis)} APIs")
PY
  done
elif [ -n "${CI:-}" ]; then
  echo "PE test needs mingw and pefile" >&2; exit 1
else
  echo "skip: PE test (no mingw or pefile)"
fi
