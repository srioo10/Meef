#!/usr/bin/env python3
"""Name PE imports in objdump output, so calls through the IAT read like ELF @plt calls.

    python3 pe_imports.py sample.exe sample.asm     # rewrites sample.asm in place

`call QWORD PTR [rip+0x10bfc]  # 0x140011c30` and `call DWORD PTR ds:0x413c34`
become `call ... <USER32.dll!MessageBoxA>`. Calls to a `jmp [IAT]` thunk get the
thunk's import name too. The parser picks the name up from the <...> part.
"""
import re
import sys

import pefile

# address, optional raw bytes, optional prefixes, call/jmp, operands
LINE = re.compile(r"^(\s*([0-9a-f]+):\t(?:[0-9a-f]{2} [0-9a-f ]*\t)?(?:(?:bnd|notrack) +)*(call|jmp)\s+)(.*)$")
DIRECT = re.compile(r"(?:0x)?([0-9a-f]+)(?: <[^>]*>)?")


def clean(raw):
    """An import name from the file. It must not break the <DLL!function> line or add new lines."""
    return re.sub(r"[\x00-\x20\x7f<>+!#]", "_", raw.decode(errors="replace"))


def iat_map(path):
    """IAT slot address -> 'DLL!function' for normal and delay-load imports. {} if it is not a PE."""
    try:
        pe = pefile.PE(path, fast_load=True)
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"]])
    except pefile.PEFormatError:
        return {}
    names = {}
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) + getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", []):
        dll = clean(entry.dll)
        for imp in entry.imports:
            fn = clean(imp.name) if imp.name else f"ord{imp.ordinal}"
            names[imp.address] = f"{dll}!{fn}"
    return names


def slot(ops):
    """Address of the memory word a `call/jmp PTR ...` reads, or None."""
    ops, _, comment = ops.partition("#")
    if "PTR" not in ops:
        return None
    if "[rip" in ops:   # objdump resolves rip-relative operands in the comment
        m = re.match(r"\s*(?:0x)?([0-9a-f]+)", comment)
    else:
        m = re.search(r"ds:0x([0-9a-f]+)\s*$", ops)
    return int(m.group(1), 16) if m else None


def annotate(lines, iat):
    hits = []   # (line index, operands without comment, name)
    thunks = {}
    for i, line in enumerate(lines):
        m = LINE.match(line)
        if not m:
            continue
        name = iat.get(slot(m.group(4)))
        if name:
            hits.append((i, m.group(4).partition("#")[0].rstrip(), name))
            if m.group(3) == "jmp":
                thunks[int(m.group(2), 16)] = name
    for i, ops, name in hits:
        lines[i] = LINE.match(lines[i]).group(1) + f"{ops} <{name}>"
    for i, line in enumerate(lines):
        m = LINE.match(line)
        d = DIRECT.fullmatch(m.group(4).strip()) if m else None
        if d and int(d.group(1), 16) in thunks:
            lines[i] = m.group(1) + f"{d.group(1)} <{thunks[int(d.group(1), 16)]}>"
    return lines


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    binary, asm = sys.argv[1:]
    with open(asm, encoding="utf-8", errors="replace") as f:
        lines = f.read().split("\n")
    with open(asm, "w") as f:
        f.write("\n".join(annotate(lines, iat_map(binary))))
