#!/bin/bash
# Frontend tests: known CFG on a hand-checked function, raw-bytes input, and full coverage on a real binary.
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
