#!/usr/bin/env python3
"""Binary -> Meef IR -> the 38 whole-file features the classifier uses.

    python3 data/models/extract_features.py sample.exe      # prints the features
"""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
PARSER = REPO / "src/cd_frontend/meef_parser"
IMPORTS = REPO / "pe_imports.py"
OPCODES = ["CALL", "MOV", "PUSH", "POP", "JMP", "RET", "ADD", "SUB", "XOR", "TEST"]


def ir_for(binary, timeout=300):
    """objdump -> pe_imports.py -> meef_parser. Raises on any failure or timeout."""
    with tempfile.TemporaryDirectory() as tmp:
        asm, out = Path(tmp, "a.asm"), Path(tmp, "ir.json")
        with open(asm, "w") as f:
            subprocess.run(["objdump", "-d", "-M", "intel", "--no-show-raw-insn", "-w", str(Path(binary).resolve())],  # resolved path: a name like -x or @file must not become an option
                           stdout=f, stderr=subprocess.DEVNULL, check=True, timeout=timeout)
        subprocess.run([sys.executable, "-I", str(IMPORTS), str(binary), str(asm)], check=True, timeout=timeout)
        subprocess.run([str(PARSER), str(asm), str(out)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       check=True, timeout=timeout)
        return json.loads(out.read_text())


def ir_features(ir):
    """Same 38 features the old model used, so the retrain tests the new IR, not a new feature design."""
    f = {k: ir["behavior"].get(k, 0) for k in
         ["uses_network", "uses_fileops", "uses_registry", "uses_memory", "uses_injection", "uses_crypto", "uses_persist"]}
    cfg = ir["cfg"]
    f.update(cfg_num_blocks=cfg["num_blocks"], cfg_num_edges=cfg["num_edges"],
             cfg_branch_density=cfg["branch_density"], cfg_cyclomatic_complexity=cfg["cyclomatic_complexity"])

    counts = sorted((a["count"] for a in ir["apis"]), reverse=True)
    f["num_unique_apis"] = len(counts)
    f["total_api_calls"] = sum(counts)
    for i in range(10):
        f[f"top_api_{i + 1}_count"] = counts[i] if i < len(counts) else 0

    ops = {o["name"]: o["count"] for o in ir["opcodes"]}
    total = sum(ops.values())
    f["num_unique_opcodes"] = len(ops)
    f["total_opcodes"] = total
    for op in OPCODES:
        f[f"opcode_{op.lower()}_count"] = ops.get(op, 0)
    f["call_ratio"] = ops.get("CALL", 0) / total if total else 0.0
    f["jmp_ratio"] = ops.get("JMP", 0) / total if total else 0.0
    f["api_to_opcode_ratio"] = f["total_api_calls"] / total if total else 0.0
    return f


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    print(json.dumps(ir_features(ir_for(sys.argv[1])), indent=1))
