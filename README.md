# YarG for Yara
## Yet another rule generator for Yara

[![Ask DeepWiki](https://deepwiki.com/badge.svg)](https://deepwiki.com/r0ny123/yarg)

IDAPython plugin for generating whole YARA rules/patterns from x86/x86-64 code. Operation called 'parameterization'
applies to selected code/function. This operation finds alternatives for any possible operands and creates a pattern
based on that information.

Example rule you can found in examples folder.

Tested on IDA Pro 9.3+.

![example gif](examples/example.gif)

## Installation

Install runtime dependencies into the Python environment used by IDA:

~~~
    ~/.idapro/venv/bin/python -m pip install -U -r requirements.txt
~~~

Copy `yarg.py` and the `yarg/` package to your IDA user plugin folder, typically:

~~~
    ~/.idapro/plugins
~~~

YarG uses YARA-X to compile-check, format, and compile-check again before showing generated rules. The selected
instruction, selected range, selected basic block, and selected function actions all produce complete YARA rules.
Generated strings include assembly comments with aligned raw-byte and disassembly columns.

## Generated rules

~~~
rule generate_rule_bb_0000000140017611 {
  meta:
    description   = "Basic block in sub_140017600"
    sample_sha256 = "0c27d86f4c51211f08a882389b9aebb87bcc540c320ecceb40d339406b802b94"
    source        = "0x140017611-0x14001763f, x86 64-bit"
    generator     = "YarG 1.1"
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

The block comment is the original code; the string below it is what the rule matches. With *Choose which
instructions to keep* ticked, selection and basic-block rules first show the instructions with checkboxes:
each run you leave out becomes one jump, so the rule anchors on the instructions that make the code
recognisable and tolerates changes between them. Generic instructions start unticked as a suggestion.

With *Also match other samples* ticked you choose other files of the same family. Each pattern is then
loosened only where those samples differ (a changed key, a different register) and code they do not share is
left out, so the rule covers the variants you have without wildcarding everything.

## Development

~~~
    ~/.idapro/venv/bin/python -m pip install -U -r requirements-dev.txt
    ~/.idapro/venv/bin/python -m compileall -q yarg yarg.py
    ~/.idapro/venv/bin/python -m pytest
~~~

The tests mock IDA, so they run anywhere. `tests/test_idalib_integration.py` additionally drives a real
IDA database through idalib and is skipped where the `idapro` package is not installed.

## Benchmark

`benchmarks/variant_bench.py` measures what the rules are for: surviving a rebuild. It compiles
`benchmarks/corpus.c` (16 routines of the kind found in loaders and stealers) several ways, generates a
function rule per routine from the base build, and counts how many still match in each rebuild and how
many unrelated files any rule hits. It needs idalib and a C compiler that can target x86-64.

~~~
    ~/.idapro/venv/bin/python benchmarks/variant_bench.py --clean-dir /usr/bin --clean-dir /usr/sbin
    ~/.idapro/venv/bin/python benchmarks/variant_bench.py --sample path/to/binary --clean-dir /usr/bin
    ~/.idapro/venv/bin/python benchmarks/variant_bench.py --train keys --clean-dir /usr/bin
    ~/.idapro/venv/bin/python benchmarks/variant_bench.py --sample a.bin --also b.bin --clean-dir /usr/bin
~~~

With Apple clang 21 targeting x86-64 and default settings: shifted layout 16/16, changed constants 15/16,
changed stack frames 16/16, all three 15/16, frame pointer omitted 6/16, `-Os` 3/16, and no hits on 1,941
system binaries. Rebuilds with different compiler flags change the code itself and are the weak spot.

## How it work ?

According to intel manual a instruction have the following structure

| Instruction prefix | Opcode | Mod R/M | SIB | Displacement | Immediate value |
| -------------------|--------|---------|-----|--------------|-----------------|

Let's consider that parts.

#### Instruction prefix

The REX prefix stays literal unless a register field of the instruction is wildcarded. Each
register-extension bit (R/X/B) varies only when the ModR/M, SIB or opcode register field it
extends is wildcarded. With *Keep the operand size fixed (REX.W)* enabled, the operand-size bit (W) is held to
its observed value, so a 64-bit-operand instruction no longer matches its 32-bit-operand
cousin; otherwise W varies together with the registers.

#### Mod R/M

| Mod  | Reg  | R/M  |
|------|------|------|
| 2bit | 3bit | 3bit |

For every instruction contained **Mod R/M** byte the plugin creates a list of candidates on ModR/M positions 
uses following rules
 * *Mod* are fixed
 * *Reg* If accorded settings enabled, the plugin creates 8 possible candidates (0b000 to 0b111)
 * *R/M* If accorded settings enabled, the plugin creates 8 possible candidates (0b000 to 0b111)
 
So, 4 generation available
 * *Mod* |  ???  | ???
 * *Mod* | *REG* | ???
 * *Mod* | *REG* | *R/M*
 * *Mod* |  ???  | *R/M*
 
Besides, you can choose particular registers for parameterization

#### Scale/Index/Base

SIB byte parametersized the same way as **Mod R/M** byte but *Scale* fixed instead *Mod*

| Scale | Index | Base  |
|-------|-------|-------|
| 2bit  | 3bit  | 3bit  |

#### Displacement and Immediate value

If Displacement/Immediate value is an address or offset special trick are used. Because actual code placed in 
small range of addresses, some bytes can be fixed (last 2 or 1 byte).

## Encoding-tolerance options

Beyond operand parameterization, YarG can emit alternative-but-equivalent encodings so a rule
keeps matching the same code across different compilers, optimization levels, and code
generators. Each is toggled in the settings dialog's *Pattern options* group:

* **Match both short and near branch encodings** — `Jcc`/`JMP` emit both the short (rel8) and near
  (rel16/32) forms, e.g. `( 75 ?? | 0F 85 ?? ?? ?? ?? )`, since compilers pick the form by
  target distance.
* **Match both 1-byte and 4-byte stack offsets** — `[rsp/rbp ± disp]` accesses whose displacement
  is wildcarded match both the 1-byte and 4-byte displacement encodings.
* **Keep the operand size fixed (REX.W)** — keep operand size pinned while register-extension bits vary (see the
  *Instruction prefix* note above).
* **Keep a fixed-byte anchor in every block** — ensures every generated block keeps a fixed-byte run YARA can use as a
  scan atom, so heavily parameterized blocks stay fast to scan and still compile.
* **Function rules: vote with strong blocks only** — function rules keep the basic blocks with at least 8 fixed
  bytes and require a majority of them, dropping boilerplate that would otherwise match everywhere.
* **Allow up to 4 inserted bytes between instructions** *(opt-in, off by default)* — insert a bounded `[0-4]`
  jump between instructions to tolerate inserted NOPs, padding, or minor code motion. Raises
  recall at the cost of precision, so enable it deliberately.

Every generated pattern is still guaranteed to match the exact bytes it was built from; this
invariant is enforced by a differential fuzz test across both bitnesses.

## References

* [Intel® 64 and IA-32 ArchitecturesSoftware Developer’s ManualVolume 2 (2A, 2B, 2C & 2D):Instruction Set Reference, A-Z](https://www.intel.com/content/dam/www/public/us/en/documents/manuals/64-ia-32-architectures-software-developer-instruction-set-reference-manual-325383.pdf "Intel manual")
* [OS Dev wiki: X86-64_Instruction_Encoding](https://wiki.osdev.org/X86-64_Instruction_Encoding "OSDev wiki")
* [Opcode table for x86](http://ref.x86asm.net/coder32.html "Opcode table for x86")
* [Yara docs](https://yara.readthedocs.io/en/stable/writingrules.html#private-strings "Yara docs")
