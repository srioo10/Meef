#!/usr/bin/env python3
"""Build data/models/dataset.csv, <root>/features.csv (IR) and <root>/static.csv from samples laid out
as <root>/<label>/<group>/**.

    python3 data/models/build_dataset.py /path/to/meef_data            # v1 pool, PREREG.md
    python3 data/models/build_dataset.py /path/to/meef_v2_data --v2    # v2 test set, PREREG_v2.md

label is benign or malicious, group is the vendor or family. Filters, caps, pipeline
drops and the grouped split follow data/models/PREREG.md (v1) or PREREG_v2.md (--v2: benign cap 12,
files already in dataset.csv dropped, every row is test, written to dataset_v2.csv). Files are only
read (objdump, pefile), never run. The feature files stay next to the samples, out of git.
"""
import csv
import hashlib
import math
import random
import sys
from collections import defaultdict
from multiprocessing import Pool
from pathlib import Path

import pefile

from extract_features import ir_features, ir_for
from static_features import static_features

MAX_SIZE = 20 * 1024 * 1024
BENIGN_CAP = 40
TEST_SHARE = 0.25
MACHINES = {0x14c: "x86", 0x8664: "x64"}
OUT = Path(__file__).with_name("dataset.csv")


def toolchain(pe, data):
    """Rough compiler/packer guess, for describing the dataset only (never a feature)."""
    sections = {s.Name.rstrip(b"\0") for s in pe.sections}
    dlls = {e.dll.lower() for e in getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])}
    if b"UPX0" in sections: return "upx"
    if b"Nullsoft" in data: return "nsis"
    if b"Go build ID:" in data or b"runtime.goexit" in data: return "go"
    if b"/rustc/" in data or b"rust_panic" in data: return "rust"
    if b"CODE" in sections or b"Embarcadero" in data or b"Borland" in data: return "delphi"
    if b"msvbvm60.dll" in dlls: return "vb6"
    if b"GCC: (" in data or b"Mingw-w64" in data or b"/4" in sections: return "gcc"
    if pe.parse_rich_header(): return "msvc"
    return "other"


def pe_info(path):
    """PREREG local filters. Returns descriptive columns, or None if the file is out."""
    if path.stat().st_size > MAX_SIZE:
        return None
    data = path.read_bytes()
    if data[:2] != b"MZ":
        return None
    try:
        pe = pefile.PE(data=data, fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
    except pefile.PEFormatError:
        return None
    dirs = pe.OPTIONAL_HEADER.DATA_DIRECTORY
    clr = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"]
    if pe.FILE_HEADER.Machine not in MACHINES or len(dirs) <= clr or dirs[clr].VirtualAddress:
        return None
    return {
        "sha256": hashlib.sha256(data).hexdigest(),
        "arch": MACHINES[pe.FILE_HEADER.Machine],
        "toolchain": toolchain(pe, data),
        "size": len(data),
        "n_imports": sum(len(e.imports) for e in getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])),
    }


def split(rows):
    """Whole groups to test, in seeded order, until test holds >= TEST_SHARE of the class."""
    for label in ("benign", "malicious"):
        mine = [r for r in rows if r["label"] == label]
        groups = sorted({r["group"] for r in mine})
        random.Random(0).shuffle(groups)
        test, n = set(), 0
        for g in groups:
            if n >= math.ceil(TEST_SHARE * len(mine)):
                break
            test.add(g)
            n += sum(r["group"] == g for r in mine)
        for r in mine:
            r["split"] = "test" if r["group"] in test else "train"


def build(root, cap=BENIGN_CAP, exclude=frozenset()):
    by_hash = {}
    seen_in = defaultdict(set)
    for label in ("benign", "malicious"):
        for gdir in sorted((root / label).iterdir()):
            for f in sorted(p for p in gdir.rglob("*") if p.is_file()):
                info = pe_info(f)
                if not info or info["sha256"] in exclude:
                    continue
                seen_in[info["sha256"]].add(label)
                by_hash.setdefault(info["sha256"], {"label": label, "group": gdir.name, "path": f, **info})
    rows = [r for h, r in by_hash.items() if len(seen_in[h]) == 1]
    if len(rows) < len(by_hash):
        print(f"dropped {len(by_hash) - len(rows)} hashes found in both classes")

    capped = []
    for g in sorted({r["group"] for r in rows}):
        mine = sorted((r for r in rows if r["group"] == g), key=lambda r: r["sha256"])
        if mine[0]["label"] == "benign" and len(mine) > cap:
            mine = sorted(random.Random(0).sample(mine, cap), key=lambda r: r["sha256"])
        capped += mine

    with Pool(4) as pool:  # modest, laptop
        feats = pool.map(features_or_none, [r["path"] for r in capped], chunksize=1)
    kept = [{**r, "ir": f[0], "st": f[1]} for r, f in zip(capped, feats) if f]
    print(f"pipeline failures dropped: {len(capped) - len(kept)} "
          f"({', '.join(r['group'] for r, f in zip(capped, feats) if not f) or 'none'})")
    if exclude:
        for r in kept:
            r["split"] = "test"
    else:
        split(kept)
    return kept


def features_or_none(path):
    try:
        return ir_features(ir_for(path)), static_features(path)
    except Exception as e:  # objdump/parser failure or timeout: PREREG drops the file
        print(f"pipeline failed on {path.name}: {type(e).__name__}", file=sys.stderr)
        return None


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3) or sys.argv[2:] not in ([], ["--v2"]):
        sys.exit(__doc__)
    root, v2 = Path(sys.argv[1]), sys.argv[2:] == ["--v2"]
    if v2:
        v1 = {r["sha256"] for r in csv.DictReader(open(OUT))}
        rows, out = build(root, cap=12, exclude=v1), OUT.with_name("dataset_v2.csv")
    else:
        rows, out = build(root), OUT
    rows.sort(key=lambda r: (r["label"], r["group"], r["sha256"]))
    cols = ["sha256", "label", "group", "split", "arch", "toolchain", "size", "n_imports"]
    tables = ((out, cols, [{k: r[k] for k in cols} for r in rows]),
              (root / "features.csv", ["sha256", *rows[0]["ir"]], [{"sha256": r["sha256"], **r["ir"]} for r in rows]),
              (root / "static.csv", ["sha256", *rows[0]["st"]], [{"sha256": r["sha256"], **r["st"]} for r in rows]))
    for path, fields, table in tables:
        with open(path, "w", newline="") as f:
            w = csv.DictWriter(f, fields)
            w.writeheader()
            w.writerows(table)
        print(f"wrote {len(table)} rows to {path}")
