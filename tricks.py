#!/usr/bin/env python3
"""Finds tricks malware uses, from what the code does and not from the names it imports.

    ./tricks.py sample.exe [more files] [--json]      # disassembles, runs meef_parser, reads the IR
    ./tricks.py out.json                              # an IR file meef_parser already wrote

It follows values through the three-address code of each function and each loop: a loop that reads memory, XORs it and writes
it back is a decoder, whatever it is called. Static only, nothing is run.
"""
import json, re, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ABOUT = {"decode-loop": ("T1140", "a loop reads memory, XORs it and writes it back: code or strings being decoded"),
         "hash-loop": ("T1027.007", "a loop turns a string into a number with rotate and add: how shellcode finds an API without naming it"),
         "peb": ("T1106", "reads the PEB, Windows' own process record, usually to find loaded DLLs without importing anything"),
         "debugger-check": ("T1622", "reads BeingDebugged from the PEB"),
         "raw-syscall": ("T1106", "calls the kernel directly, past any hook in the system libraries"),
         "timing-check": ("T1497.003", "reads the CPU clock twice and compares: a debugger or sandbox makes the gap longer"),
         "stack-string": ("T1027", "builds a string on the stack piece by piece, so it isn't in the file's strings")}
FAMILY = {n: f for f, names in {"a": "rax eax ax al ah", "b": "rbx ebx bx bl bh", "c": "rcx ecx cx cl ch", "d": "rdx edx dx dl dh", "si": "rsi esi si sil", "di": "rdi edi di dil", "bp": "rbp ebp bp bpl", "sp": "rsp esp sp spl",
                                **{f"r{i}": f"r{i} r{i}d r{i}w r{i}b" for i in range(8, 16)}}.items() for n in names.split()}
REG = re.compile(r"\b[a-z][a-z0-9]{1,4}\b"); MEM = re.compile(r"(?:[a-z]s:)?\[[^\]]*\]"); NUM = re.compile(r"-?0x[0-9a-f]+|-?\d+")


def regs(text): return {FAMILY.get(r) or "v" + r[3:] for r in REG.findall(text) if r in FAMILY or r[:3] in ("xmm", "ymm", "zmm")}
def memory(text): m = MEM.search(text); return m and m[0]
def on_stack(mem): return bool(regs(mem) & {"bp", "sp"})
def number(text): return int(text, 0) if NUM.fullmatch(text.strip()) else None


def rings(succ):
    """Groups of blocks that can all reach each other (Tarjan, without recursion)."""
    order, low, stack, on, out = {}, {}, [], set(), []
    for root in succ:
        if root in order: continue
        todo = [(root, iter(succ[root]))]; order[root] = low[root] = len(order); stack.append(root); on.add(root)
        while todo:
            n, kids = todo[-1]
            for k in kids:
                if k not in succ: continue
                if k not in order: order[k] = low[k] = len(order); stack.append(k); on.add(k); todo.append((k, iter(succ[k]))); break
                if k in on: low[n] = min(low[n], order[k])
            else:
                todo.pop()
                if todo: low[todo[-1][0]] = min(low[todo[-1][0]], low[n])
                if low[n] == order[n]:
                    group = set()
                    while True:
                        k = stack.pop(); on.discard(k); group.add(k)
                        if k == n: break
                    if len(group) > 1 or n in succ[n]: out.append(group)
    return out


def loops(blocks):
    """The loops of a function, the ones inside other loops too."""
    by_id = {b["id"]: b for b in blocks}; before, out, todo = {}, [], [set(by_id)]
    for b in blocks:
        for k in b["succs"]: before.setdefault(k, set()).add(b["id"])
    while todo:
        part = todo.pop()
        for group in rings({n: by_id[n]["succs"] for n in sorted(part)}):
            out.append([by_id[n] for n in sorted(group)])
            inside = group - {n for n in group if before.get(n, set()) - group}         # take the way in out, and what still goes round is a loop inside it
            if len(group) > 1: todo.append(inside if len(inside) < len(group) else group - {min(group)})
    return out


def split(line):
    """'a = b op c' -> (a, 'b op c'). Vector and rotate instructions stay opaque in the IR, so give them the same shape."""
    if m := re.match(r"v?pxor[dq]?\s+([^,]+),(.+)", line): parts = [x.strip() for x in m[2].split(",")]; x = parts[0] if len(parts) > 1 else m[1].strip(); return m[1].strip(), f"{x} ^ {parts[-1]}" if x != parts[-1] else "0"
    if m := re.match(r"(ro[lr])\s+([^,]+),(\S+)", line): x = m[2].split("PTR ")[-1].strip(); return x, f"{x} {m[1]} {m[3]}"
    if m := re.match(r"rorx\s+([^,]+),([^,]+),(\S+)", line): return m[1].strip(), f"{m[2].split('PTR ')[-1].strip()} ror {m[3]}"
    if m := re.match(r"v?movdq[ua](?:8|16|32|64)?\s+([^,]+),(.+)", line): return m[1].split("PTR ")[-1], m[2].split("PTR ")[-1]
    a, eq, b = line.partition(" = "); return (a.strip(), b.strip()) if eq and not line.startswith(("if ", "flags")) else (None, line)


def in_loop(loop):
    """What a loop does to the memory it reads. Two passes, since a value can come around from the end of the loop."""
    loaded, mixed, turned, key, by, found = set(), set(), set(), {}, {}, {}
    if sum(len(b["tac"]) for b in loop) > 80: return found                          # these tricks are small loops; a big one mixes too much together
    moving = {r for b in loop for l in b["tac"] for r in [split(l)[0]] if r and not memory(r) for r in regs(r)}
    slot = lambda x: memory(x) if memory(x) and on_stack(memory(x)) else None        # an unoptimised build keeps its variables on the stack
    for _ in range(2):
        for b in loop:
            for line in b["tac"]:
                to, what = split(line)
                if to is None: continue
                mem_to, mem_in = memory(to), memory(what); src = ({slot(what)} if slot(what) else set()) | regs(MEM.sub(" ", what)); fresh = bool(mem_in and not on_stack(mem_in))
                name = slot(to) or (next(iter(regs(to)), None) if not mem_to else None); same = to in what.split()
                xor = re.fullmatch(r"(.+?) \^ (.+)", what); other = xor and xor[2].strip()
                if mem_to and not on_stack(mem_to) and regs(mem_to) & moving:
                    if xor and mem_in == mem_to: found["decode-loop"] = (b, other)               # [p] = [p] ^ k
                    elif not xor and src & mixed: found["decode-loop"] = (b, next((key[k] for k in sorted(src & mixed) if key.get(k)), None))
                if name is None: continue
                was_loaded, was_mixed = src & loaded, src & mixed
                if xor and (fresh or src & (loaded | mixed)): mixed.add(name); key[name] = other
                elif m := re.search(r" (ro[lr]) (0x)?([0-9a-f]+)$", what): turned.add(name); by[name] = m[1] + " " + str(int(m[3], 16))
                elif name in turned and re.search(r" [+^] ", what) and same and was_loaded - {name}: found["hash-loop"] = (b, by[name])
                elif not same: [s.discard(name) for s in (loaded, mixed)]
                if (fresh and re.match(r"[zs]ext\(", what)) or (fresh and not xor and not same): loaded.add(name)
                elif not same and was_loaded and not xor: loaded.add(name)
                if not same and not xor and was_mixed: mixed.add(name); key.setdefault(name, key.get(next(iter(was_mixed))))
    return found


def strings_on_stack(block):
    """Text put together from constants stored next to each other."""
    const, cells = {}, {}
    for line in block["tac"]:
        to, what = split(line)
        if to is None: continue
        m = memory(to); v = number(what); v = const.get(what) if v is None else v
        if m and on_stack(m) and v is not None and (at := re.fullmatch(r"\[(\w+)([+-]0x[0-9a-f]+)?\]", m)): cells.setdefault(at[1], {})[int(at[2] or "0", 16)] = v & (1 << 64) - 1
        elif not m and to in FAMILY:
            for r in [r for r in const if FAMILY[r] == FAMILY[to]]: del const[r]
            if number(what) is not None: const[to] = v
    out = []
    for base, at in cells.items():
        spots, raw = sorted(at), {}
        for i, o in enumerate(spots):
            size = max(1, (at[o].bit_length() + 7) // 8); room = spots[i + 1] - o if i + 1 < len(spots) else 8
            for k, byte in enumerate(at[o].to_bytes(8, "little")[:min(max(size, 1), room)]): raw[o + k] = byte
        text, last = "", None
        for o in sorted(raw) + [None]:
            if o is not None and 0x20 <= raw[o] < 0x7F and (last is None or o == last + 1): text += chr(raw[o]); last = o; continue
            if len(text) >= 5 and len(set(text)) > 2: out.append(text)
            text, last = (chr(raw[o]), o) if o is not None and 0x20 <= raw[o] < 0x7F else ("", None)
    return out


def tricks(ir):
    out = []
    def add(kind, fn, block, more=""): out.append({"trick": kind, "attack": ABOUT[kind][0], "function": fn["name"], "at": block["addr"], "why": ABOUT[kind][1], "detail": more})
    for fn in ir["functions"]:
        told = set()
        for loop in loops(fn["blocks"]):
            for kind, (b, key) in in_loop(loop).items():
                if (kind, b["id"]) in told: continue
                told.add((kind, b["id"])); add(kind, fn, b, (key if key in ("ror 13", "rol 19") else "") if kind == "hash-loop" else f"key {key}" if key and number(key) is not None else "")
        clocks = [b for b in fn["blocks"] for l in b["tac"] if re.match(r"rdtscp?\b", l)]
        if len(clocks) > 1 and any(re.search(r" - (?!0x|\d)", l) for b in fn["blocks"] for l in b["tac"]): add("timing-check", fn, clocks[0])
        peb, flag = set(), set()                                     # what holds the PEB's address, and what holds the address of BeingDebugged in it
        for b in fn["blocks"]:
            for l in b["tac"]:
                to, what = split(l)
                if re.search(r"gs:(\[)?0x60\b|fs:(\[)?0x30\b", what): add("peb", fn, b); peb |= regs(to or "")
                elif to and (peb or flag):
                    where = {memory(to)} if memory(to) else regs(to); m = re.search(r"\[(\w+)(\+0x2)?\]", what); base = m and FAMILY.get(m[1])
                    if m and (base in peb if m[2] else base in flag): add("debugger-check", fn, b); peb, flag = set(), set()
                    elif re.fullmatch(r"\w+ ?\+ ?0x2", what) and regs(what) & peb: flag |= where; peb -= where
                    elif what in peb or (not memory(what) and what in FAMILY and FAMILY[what] in peb): peb |= where
                    else: peb -= where; flag -= where
                if re.match(r"syscall\b|sysenter\b", l): n = next((w for t, w in map(split, reversed(b["tac"][:b["tac"].index(l)])) if t in ("eax", "rax")), ""); add("raw-syscall", fn, b, f"number {n}" if number(n) is not None else "")
            for text in strings_on_stack(b): add("stack-string", fn, b, repr(text))
    peb = any(t["trick"] == "peb" for t in out)          # hash tables and checksums rotate and add too, so it takes the PEB or the usual ror 13 to call it API hunting
    return [t for t in out if t["trick"] != "hash-loop" or peb or t["detail"]]


def ir_of(path):
    path = Path(path)
    if path.suffix == ".json": return json.loads(path.read_text())
    with tempfile.TemporaryDirectory() as t:
        asm, out = Path(t, "x.asm"), Path(t, "x.json")
        if path.suffix == ".asm": asm = path
        else:
            with asm.open("w") as f: subprocess.run(["objdump", "-d", "-M", "intel", "--no-show-raw-insn", "-w", "--", str(path.resolve())], stdout=f, stderr=subprocess.DEVNULL, check=True)
        subprocess.run([str(HERE / "src/cd_frontend/meef_parser"), str(asm), str(out)], check=True, capture_output=True)
        return json.loads(out.read_text())


def main():
    files = [a for a in sys.argv[1:] if a != "--json"]
    if not files: sys.exit(__doc__)
    all_of = {}
    for f in files:
        try: all_of[f] = tricks(ir_of(f))
        except (OSError, ValueError, subprocess.CalledProcessError) as e: print(f"{f}: can't read it ({e})", file=sys.stderr); all_of[f] = None
    if "--json" in sys.argv: print(json.dumps(all_of, indent=1))
    else:
        for f, got in all_of.items():
            if got is None: continue
            print(f"{f}: {len(got)} found" if got else f"{f}: none of the tricks I know")
            for t in got: print(f"  {t['trick']:14} {t['function']} at {t['at']}  {t['detail']}\n{'':17}{t['why']} [{t['attack']}]")
    sys.exit(2 if None in all_of.values() else 0)


if __name__ == "__main__": main()
