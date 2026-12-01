# YarG for Yara

An IDA Pro plugin that turns x86/x86-64 code into YARA hex rules built to survive a rebuild. It masks the
parts of each instruction that change between variants (registers, addresses, constants, encoding choices)
and keeps the bytes that identify the code.

Requires IDA Pro 9.3 or later.

![example gif](examples/example.gif)

## Installation

With [HCLI](https://hcli.docs.hex-rays.com/), which also installs the Python dependencies:

~~~
hcli plugin install https://github.com/r0ny123/yarg/releases/download/v1.2.0/yarg-1.2.0.zip
~~~

Or by hand: install `requirements.txt` into the Python environment IDA uses, then copy `ida-plugin.json`,
`yarg.py` and the `yarg/` package into a `yarg` folder under your IDA user plugin directory
(`~/.idapro/plugins` on Linux and macOS, `%APPDATA%\Hex-Rays\IDA Pro\plugins` on Windows).

## Usage

Right-click in the disassembly view and open **YarG for Yara**, or use the shortcut:

| Rule from | Shortcut |
|---|---|
| Selected range | `Ctrl+Alt+R` |
| Selected function | `Ctrl+Alt+F` |
| Selected instruction | `Ctrl+Alt+I` |
| Selected basic block | `Ctrl+Alt+L` |

A settings dialog opens first; every option has a tooltip. The finished rule is shown in a viewer with
**Copy rule** and **Save as...**. Every rule is compiled with YARA-X before it is shown, and each
instruction's pattern is checked against that instruction's own bytes.

## Generated rules

~~~
rule generate_rule_bb_0000000140017611 {
  meta:
    description   = "Basic block in sub_140017600"
    sample_sha256 = "0c27d86f4c51211f08a882389b9aebb87bcc540c320ecceb40d339406b802b94"
    source        = "0x140017611-0x14001763f, x86 64-bit"
    generator     = "YarG 1.2"
    date          = "2026-12-01"

  strings:
    /*
     * 140017611 | 48 81 EC C8 07 00 00          | sub rsp, 0x7c8
     * 140017618 | 48 8D AC 24 80 00 00 00       | lea rbp, [rsp + 0x80]
     * 140017620 | 49 89 CE                      | mov r14, rcx                      (skipped)
     * 140017623 | 48 8D 05 43 D6 01 00          | lea rax, [rip + 0x1d643]
     * 14001762A | 48 89 85 98 01 00 00          | mov qword ptr [rbp + 0x198], rax  (skipped)
     * 140017631 | 41 0F B7 36                   | movzx esi, word ptr [r14]
     */
    $code_at_0000000140017611 = {
      48 81 EC ?? ?? ?? ??
      48 8D (AC 24 ?? ?? ?? ?? | 6C 24 ??)                              [0-7]
      (48 | 4C) 8D (05 | 0D | 15 | 1D | 25 | 2D | 35 | 3D) ?? ?? ?? 00  [0-11]
      (40 | 41 | 44 | 45) 0F B7 (0? | 1? | 2? | 3?)
    }

  condition:
    uint16(0) == 0x5A4D and $code_at_0000000140017611
}
~~~

The block comment is the original code; the string below it is what the rule matches. `meta` records where
the rule came from, and the condition starts with a magic check for the loaded file's format.

A function rule has one string per basic block; a block longer than 64 instructions is split into several.
By default it keeps the blocks with at least 8 fixed bytes and requires a majority of them. It warns when
no block is that strong, or when the function is library code or a thunk.

Two options widen a rule deliberately:

* **Choose which instructions to keep** (selection and basic-block rules) lists the instructions with
  checkboxes. Each run you leave out becomes one bounded jump, as in the example above. Generic
  instructions start unticked.
* **Also match other samples** takes other files of the same family. Each pattern is loosened only where
  those samples differ, and code they do not share is left out.

## How masking works

| Part of the instruction | What the rule does |
|---|---|
| Prefixes, opcode | Kept. A register encoded in the opcode varies if that register is wildcarded. |
| REX | A register-extension bit varies only when the field it extends is wildcarded. The operand-size bit stays fixed unless *Keep the operand size fixed (REX.W)* is off. |
| ModR/M, SIB | *Mod* and *Scale* are kept. Register fields become alternations over the registers ticked in the settings. |
| Displacement, immediate | Wildcarded per the settings. For addresses the high bytes are kept, since code sits in a small address range. |
| Relative branches | Target wildcarded; short and near encodings both match. |
| Stack offsets | 1-byte and 4-byte displacement encodings both match. |

If masking leaves a block without a fixed-byte run for YARA to scan with, one instruction keeps its
registers fixed. *Allow up to 4 inserted bytes between instructions* is off by default: it tolerates
padding and junk at the cost of precision.

## Benchmark

`benchmarks/variant_bench.py` compiles `benchmarks/corpus.c` (16 routines of the kind found in loaders and
stealers) several ways, builds a function rule per routine from the base build, and counts how many still
match each rebuild and how many unrelated files any rule hits. It needs idalib and a C compiler that can
target x86-64.

~~~
python benchmarks/variant_bench.py --clean-dir /usr/bin
python benchmarks/variant_bench.py --sample a.bin --also b.bin --clean-dir /usr/bin
~~~

With Apple clang 21 and default settings: shifted layout 16/16, changed constants 15/16, changed stack
frames 16/16, all three 15/16, frame pointer omitted 6/16, `-Os` 3/16, and no hits on 1,941 system
binaries. Rebuilds with different compiler flags change the code itself and are the weak spot. Training on
the changed-constants build (`--train keys`) raised that row and "all three" to 16/16; its effect on the
compiler-flag rebuilds has not been measured.

## Development

~~~
python -m pip install -r requirements-dev.txt
python -m pytest
~~~

Run these with the Python environment IDA uses. The tests mock IDA, so they also run without it;
`tests/test_idalib_integration.py` drives a real database through idalib and is skipped where the `idapro`
package is missing.

## References

* [Intel 64 and IA-32 Architectures Software Developer's Manual, Volume 2](https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sdm.html)
* [OSDev wiki: x86-64 instruction encoding](https://wiki.osdev.org/X86-64_Instruction_Encoding)
* [YARA-X: hex patterns](https://virustotal.github.io/yara-x/docs/writing_rules/hex-patterns/)
