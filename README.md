# Meef

**Finds the tricks malware uses to hide, by reading its machine code.**

Malware often hides the names of the functions it calls, so tools that look at names see nothing. Meef looks at what the code does instead. It never runs the file.

```
$ ./tricks.py sample
sample: 11 found
  hash-loop      .text at 0x4005d0  ror 13
                 a loop turns a string into a number with rotate and add: how shellcode finds an API without naming it [T1027.007]
  decode-loop    .text at 0x4007c0  key 0x5a
                 a loop reads memory, XORs it and writes it back: code or strings being decoded [T1140]
  stack-string   .text at 0x400654  'cmd.exe /c'
                 builds a string on the stack piece by piece, so it isn't in the file's strings [T1027]
  ...
```

It also finds debugger checks, direct system calls, sandbox checks that use the clock, and code that reads Windows' process data (the PEB). The codes in brackets are MITRE ATT&CK numbers.

## Try it

You need Linux and Python 3.12 or newer. It reads Linux and Windows programs, 32 and 64 bit.

```bash
sudo apt install gcc make flex bison binutils     # Fedora: sudo dnf install gcc make flex bison binutils
git clone https://github.com/srioo10/Meef
cd Meef
make -C src/cd_frontend
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
./tricks.py some_program
```

Add `--json` for scripts.

## How it works

It reads machine code the way a compiler reads source code, and turns it into simple steps.

```
program → assembly → which block jumps where → simple steps like "a = b + c" → JSON
```

The tricks are found in those simple steps. You can also use the JSON for your own rules. [How each stage works, and what the JSON looks like](docs/how-it-works.md).

## Does it cry wolf?

On 250 normal programs from `/usr/bin` it flagged 17: 16 for decoding loops and one for reading the clock. All of them really do that, for example ssh-add. So one finding is a hint, not a verdict.

## Limits

- It can't tell you whether a file is safe. I tried to train a classifier for that twice, and [both tries missed the mark](docs/classifier.md).
- Functions the program looks up while it runs stay unnamed.
- Some jumps can't be followed, and it marks those instead of guessing.

[MIT licence](LICENSE)
