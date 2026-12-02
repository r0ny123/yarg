# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.2.1] - 2026-12-02

### Changed
- The basic-block shortcut is `Ctrl+Alt+N`; `Ctrl+Alt+B` is IDA's own shortcut for the Breakpoints window.
- An FS- or GS-relative displacement (a TEB or TLS offset such as `gs:[0x30]`) is kept literal instead of being masked as an address.
- The benchmark builds its baseline with `-fno-omit-frame-pointer`, so the "frame pointer omitted" variant differs from it on compilers whose `-O2` already omits frame pointers.
- The idalib integration test now fails when the benchmark fails, and is skipped only where idalib or an x86-64 C compiler is missing.

### Fixed
- A multi-sample rule is scanned against every chosen sample once finished and refused if it misses one. Before, a sample of another file format was listed in `also_matches` although the file-type check rejected it.
- A selection containing bytes that do not decode is refused with the address of the first such byte, instead of yielding a rule for the part before it. A function rule leaves such a block out and says so.
- `ror r/m, cl` no longer matches the other rotates and shifts: the ModR/M reg field of a group opcode selects the operation and is never treated as a register.
- A 64-bit absolute address encoded through a SIB byte with no base and no index has its address masked per the settings and its SIB byte kept; it was the other way round.
- "Wildcard constants used with a general-purpose register" now also covers instructions that carry the register in the opcode (`mov eax, imm32`) or imply it (`add eax, imm32`).
- `SIL`, `DIL`, `SPL` and `BPL` are wildcarded like the other registers.
- With both register fields of a ModR/M or SIB byte wildcarded, the last instruction of a pattern no longer admits the encodings that add a SIB byte or a 32-bit displacement, so a rule cannot match the start of a longer instruction.
- Multi-sample rules no longer fail because the fixed-byte anchor held a register the other samples change; the anchor is chosen among the instructions all samples share.
- Function rules: nested alternations no longer inflate a block's fixed-byte count, and identical blocks count as one vote.
- Function rules no longer abort on a function that ends in a tail jump.
- Rule creation is refused for processors other than x86 and x86-64.
- Reopening the settings dialog keeps the individual register checkboxes as they were left.
- The instruction pick list cannot be confirmed with nothing ticked; that used to keep every instruction without saying so.

## [1.2.0] - 2026-12-01

### Added
- A warning when the code a rule is built from lies in a function IDA recognised as library code or as a thunk, since other programs contain the same code.
- "Also match other samples": choose other files of the same family and each pattern is loosened only where needed to match all of them too. Starting from every operand wildcarded, each instruction is tightened back to the normal template as long as the pattern still matches every sample; code the samples do not share is left out. A function rule is refused if no shared block keeps 8 or more fixed bytes. The other samples' SHA-256 hashes are recorded in `meta`. Measured on two variants of one malware family: 295 functions got a rule matching both, against 202 from a single sample, with 4 rules (previously 3) hitting about 1,650 unrelated files. The benchmark gains `--train` and `--also` for this.
- "Choose which instructions to keep" for selection and basic-block rules: a list of the instructions with checkboxes, where each run you leave out becomes one bounded jump. Generic instructions (relative branches and those with fewer than two fixed bytes once masked) start unticked as a suggestion. If the result no longer matches the selected code, the rule is refused with an explanation.
- Rules carry a `meta` section: a description naming the function, the sample's SHA-256, the address range and bitness, the generator version and the date.
- The condition starts with a magic check for the loaded file's format (PE, ELF or Mach-O); raw and unknown formats get none.
- Each string is preceded by the original code as an aligned `address | bytes | disassembly` table, with left-out instructions flagged, and the pattern is laid out one kept instruction per line with any jump aligned at the end of the line.
- `benchmarks/variant_bench.py`: builds a C corpus several ways and reports how many function rules from the base build still match each rebuild, and how many unrelated files they hit. `--sample FILE` checks that every function of a real binary yields a rule that compiles and matches it.
- An integration test that runs the benchmark against a real IDA database through idalib; it is skipped where idalib is not installed.
- Creating a function rule now warns when no basic block has 8 or more fixed bytes. Such a rule is generic: on a real sample, the one function in 40 without a strong block matched 1,029 of 1,654 unrelated files, while the other 39 matched none.
- Every option in the settings dialog has a tooltip that says what it does and when to use it, and a "Restore Defaults" button resets the dialog.
- The settings accepted for one rule are offered again for the next one in the same IDA session, instead of resetting to defaults every time.
- The generated-rule tab has "Copy rule" and "Save as..." buttons.

### Changed
- Settings dialog labels are plain language ("Wildcard general-purpose registers" instead of "GP registers parametrisation"); the options and their defaults are unchanged.
- Weighted block voting now keeps the basic blocks with at least 8 fixed bytes and requires a majority of them, instead of nearly every block with a 2-byte run. On a benchmark of one program rebuilt with shifted layout, changed constants and changed stack frames, function rules matched 15 of 16 functions (previously 12) with no hits on about 1,900 unrelated binaries. Functions without such a block keep the previous strict threshold.
- The atom governor now restores an instruction's registers and encoding variants but keeps its addresses, offsets and immediates masked. It used to relock the longest instruction to literal bytes, which was usually the one holding an address, so the block stopped matching once the binary's layout shifted. Literal bytes remain the last resort.
- A wildcarded base register no longer includes the ModR/M and SIB escape encodings (`rm=100`, and `rm=101` or `base=101` with `mod=00`), which are not registers and change the instruction's length.
- The REX prefix is now literal unless a register field of the instruction is wildcarded, and each register-extension bit (`R`/`X`/`B`) varies only when the ModR/M, SIB or opcode register field it extends is wildcarded. Previously `R`/`X`/`B` always varied, so `sub rsp, 28h` became `(48|49|…|4F)83EC??`, which also matched `sub r12, …` and broke the fixed-byte run YARA uses as a scan atom. With "Hold REX.W fixed" off, `REX.W` now varies only together with the registers.
- Stack-frame disp8/disp32 size variants are emitted only when the stack displacement is wildcarded, and then in both directions regardless of the observed value: `[ebp-0x120]` now also matches a disp8 slot. A literal displacement keeps its single canonical encoding.
- Bumped the `yara-x` dependency from 1.17.0 to 1.25.0.
- Bumped `ida-domain` from 0.5.0 to 0.6.0, and the development `idapro` pin from 0.0.9 to 0.0.11 (0.6.0 requires `idapro>=0.0.10`).
- The four rule-generation actions share one handler base instead of repeating the bitness check, disassembler setup, settings dialog and database guard; warning texts and rule names are unchanged.
- Internal cleanup of the pattern engine with no change in generated patterns: explicit imports, one shared helper for "wildcard all but the last N bytes", and removal of the unused debug-print machinery and unused ModR/M/SIB predicates.

### Fixed
- A basic block of more than about a thousand instructions (straight-line obfuscated code) produced a hex string that yara-x compiles but never matches, so the rule did not match its own sample. Function rules now split a block into strings of at most 64 instructions, and a selection or basic-block rule that long is refused with an explanation.
- Stripping trailing wildcards could leave a pattern ending in a jump token, which yara-x rejects; the trailing jump is stripped as well.
- A 32-bit displacement after a `66` prefix (for example `movdqa xmm3, [rip+…]`) was read as 2 bytes, so the instruction fell back to literal bytes and its address was never masked. The displacement is now taken from the instruction layout rather than the disassembler's size field.
- The plugin manifest declared `idaVersions` as the deprecated list `["9.3"]`, which the Hex-Rays plugin manager reads as exactly 9.3, so the plugin was not offered on IDA 9.4 or 9.5. It is now the version spec `>=9.3`.
- With no selection, "create rule from selection" reported "Selected range read failed" for an invalid address instead of "Selected range is invalid": the success flag of `read_range_selection` was ignored.
- In library mode, an exception raised while the database was open was silently swallowed by a `return` inside a `finally` block.
- Generated-rule tabs were never closed on plugin unload or reload: `PluginForm.Close()` was called without its required `options` argument and the resulting `TypeError` was suppressed.
- The 16-bit `DI` register was missing from the DI register group, so `di` operands were never wildcarded while `si` operands were.
- Plugin cleanup could raise `AttributeError` when run a second time after a reload.
- `PUSH`/`POP`, `INC`/`DEC`, `XCHG` and `MOV reg, imm` opcodes that embed a register were wildcarded as a whole low nibble (`5?`, `4?`, `9?`, `B?`). Bit 3 of that nibble selects the operation, so a `push ebx` pattern also matched `pop ebx`, and `mov bl, imm8` matched `mov ebx, …` with the wrong immediate length. Only the three register bits vary now, and only when the register is selected for parameterization; otherwise the opcode stays literal, as ModR/M registers already did.

### Removed
- Accumulator ↔ generic-ModR/M encoding variants and the "Accumulator encoding variants" setting. The generic alternates were pinned to the accumulator register (`81 C0 …`), an encoding compilers do not emit, and the alternation removed every fixed byte from the instruction.

## [1.1.0] - 2026-06-11

### Added
- Branch short/near encoding variants: `Jcc`/`JMP` instructions emit both the rel8 and rel16/32 encodings as a lossless alternation, so a rule matches the same branch regardless of which form the compiler chose by target distance. Suppressed when a legacy prefix is present (an operand-size prefix changes the counterpart's length). Gated by the "Branch short/near encoding variants" setting.
- Accumulator ↔ generic-ModR/M encoding variants: ALU and `TEST` instructions on the accumulator (`AL`/`AX`/`EAX`/`RAX`) with an immediate emit all valid encodings — the accumulator short form, the generic `/r` form, and the sign-extended `83 /r` form when the immediate fits a signed byte. Gated by "Accumulator encoding variants".
- Stack-frame disp8/disp32 size variants: `[rsp/rbp ± disp]` accesses emit both the disp8 (`mod=01`) and disp32 (`mod=10`) encodings as a whole-instruction alternation, tolerating frame-layout changes that resize the displacement. Gated by "Stack-frame disp8/disp32 size variants".
- Atom governor: guarantees each generated basic-block pattern retains at least one 2-byte run of fixed bytes, so YARA can extract a usable scan atom; heavily parameterized blocks no longer degrade into a slow full scan or fail to compile. Single-instruction selections are left untouched. Gated by "Atom governor".
- Distinctiveness-weighted block voting: function rules threshold on the discriminating (atom-bearing) blocks and drop promiscuous boilerplate (e.g. a lone `ret`) when stronger blocks exist, raising precision; falls back to all blocks when none are discriminating. Gated by "Weighted block voting".
- Bounded inter-instruction gap wildcards: optional `[0-4]` jumps between block instructions tolerate inserted NOPs, padding, or a reordered independent instruction. Opt-in and disabled by default as it is false-positive sensitive. Gated by "Inter-instruction gap wildcards".
- Extended the differential fuzz suite and added exact-output regression tests covering every new encoding variant, the atom metric, and `[m-n]` jump translation.

### Changed
- REX prefix parameterization can now hold the operand-size bit (`REX.W`) fixed while keeping the register-extension bits (`R`/`X`/`B`) variable, so register substitution no longer conflates a 64-bit-operand instruction with its 32-bit-operand cousin. Previously the whole REX low nibble was wildcarded as `4?`. Gated by "Hold REX.W fixed".
- `pattern_to_regex` (and the fuzz harness equivalent) now understands YARA `[m-n]` jump tokens, translating them to bounded regex quantifiers so the self-match invariant is verified for gapped patterns too.

## [1.0.5] - 2026-06-10

### Changed
- Made ModR/M and SIB register parameterization folding lossless: alternatives are only collapsed to a nibble wildcard when they span the full nibble, so an enabled "fold same low/high 4 bits" option no longer silently widens a match into the adjacent, held register field.
- Aggregated the literal-fallback notice in pattern generation into a single per-rule message instead of printing once per affected instruction.

### Fixed
- Hardened the rule-generation actions to surface a warning instead of an unhandled traceback if the IDA database cannot be opened.
- Fixed the displacement parameterization fallback to use the clamped displacement bytes rather than the raw `instr.disp_size`, keeping it consistent with the size-clamping applied elsewhere.
- Fixed a potential stale viewer entry by registering a generated rule viewer only after it is shown successfully.

## [1.0.4] - 2026-06-10

### Added
- Added a per-instruction safety net so a generated template that does not match its own instruction bytes (degenerate/obfuscated sequences, or unmodelled encodings such as VEX/EVEX) falls back to the literal bytes, guaranteeing every generated pattern matches the code it was built from.
- Added regression tests covering zero-valued ModR/M, SIB, displacement, and opcode bytes, multi-byte opcode reconstruction, RIP-relative register-operand mapping, redundant prefixes, clamped immediate sizes, and the unmodelled-encoding fallback.
- Added a differential fuzz test (`tests/test_fuzz_patterns.py`) that disassembles random byte sequences across both bitnesses and many settings combinations and asserts every generated pattern matches its source bytes.

### Fixed
- Fixed ModR/M, SIB, and displacement bytes being dropped from generated patterns when their value was `0x00` (e.g. `[rax]`, `[rbp]`, `[rax+rax]`). Presence is now detected via instruction offsets (`modrm_offset`, `disp_offset`) and the decoded SIB object instead of a truthy check on the byte value, which had produced patterns shorter than the instruction that could not match.
- Fixed opcode bytes being dropped when an opcode byte was `0x00` (e.g. `ADD r/m8, r8`, the `0F 00 /r` group), and multi-byte opcodes being truncated (three-byte `0F 38`/`0F 3A` maps, mandatory `F3` prefixes for SSE). The opcode is now reconstructed from instruction offsets rather than filtering `instr.opcode` for truthy bytes.
- Fixed the operand locator swallowing the register operand of RIP-relative instructions: the `is_mem_rip_rel()` branch now only matches memory operands, so the ModR/M `reg` operand is mapped correctly and can be parameterized.
- Fixed redundant legacy prefixes being dropped (e.g. an `F3` on `xchg ebx, eax`): the prefix length is now decoded directly from the leading bytes rather than relying on `instr.prefix`, which capstone leaves empty for absorbed prefixes.
- Fixed runaway wildcard sequences from bogus disassembler sizes: immediate and displacement sizes are now clamped to the bytes actually present (e.g. far `ptr16:32` calls, for which capstone reports an oversized `imm_size`).

## [1.0.3] - 2026-06-09

### Added
- Added `ty` type checker (`ty==0.0.46`) to development dependencies and CI pipeline.

### Changed
- Added `PLUGIN_HIDE` flag to `YaraBuilder` so the plugin no longer appears as an inert entry in the Edit → Plugins menu; all user interaction goes through the right-click context menu.
- Replaced dynamic `setattr` loop in `SettingsDialog.__init__` with explicit per-attribute assignments so static type checkers can resolve all `_CheckControl` attributes.
- Replaced all flat PyQt5-style enum accesses with fully-qualified PySide6 equivalents: `QDialogButtonBox.StandardButton.Ok/Cancel`, `QDialog.DialogCode.Accepted`, `Qt.AlignmentFlag.AlignTop`, `QPlainTextEdit.LineWrapMode.NoWrap`, `QFontDatabase.SystemFont.FixedFont`.
- Unified duplicate `InstructionAnnotation` dataclass in `builder.py` with `YaraInstructionComment` from `yara_output.py`.

### Fixed
- Fixed `RuntimeWarning` about PyQt5 shim bitwise operation triggered in `SettingsDialog.Execute`.
- Fixed `invalid-method-override` in `Hooks.populating_widget_popup`: renamed `popup` parameter to `popup_handle` and added `ctx=None` default to match the `UI_Hooks` parent signature.
- Fixed `invalid-assignment` in `OperandParameterizer.__init__`, `Displacement` dataclass, and `OperandLocator.__init__` by annotating `modrm`, `sib`, and `disp` as `T | None`.
- Fixed `invalid-return-type` in `special_templates` by correcting its return annotation to `str | None`.

## [1.0.2] - 2026-06-08

### Added
- Added comprehensive unit tests for instruction encoding (ModR/M, SIB, Displacement) and operand locator logic.
- Added new test cases for `ida_domain_bridge` to verify function resolution and basic block iteration.

### Changed
- Refactored actions' `update` widget type checks to enable for both `BWN_DISASM` and `BWN_DISASM_ARROWS`.
- Modified action handlers' `activate` to return `1` on success instead of `0`.
- Broadened exception handling in `_is_ida_library_mode` to catch all `ImportError` subclasses.

### Fixed
- Fixed memory leakage in the settings dialog and rule viewer by clearing widget references on dialog rejection/acceptance and view close.
- Fixed SIB base R13 register decoding under REX.B prefix by checking base ID 13.
- Fixed locator register size matching by dynamically resolving base/index register sizes instead of using global bitness.
- Fixed crash risk (IndexError) in displacement and immediate parameterization when size is less than 2 under keep-last-2-bytes mode.
- Fixed fallthrough bug in displacement parameterization for SIB without base register by correctly mapping it as an absolute address.
- Fixed `is_gp_reg(0)` to correctly return `False` instead of `True` for invalid registers.
- Fixed format validation failures halting entire rule generation by falling back to verified unformatted YARA rules.

## [1.0.1] - 2026-06-08

### Added
- Added regression coverage for IDA 9 settings dialog state handling, generated YARA rule viewer tabs, `ida_domain` lifecycle cleanup, plugin reload cleanup, and 64-bit-safe YARA rule/string naming.

### Changed
- Made generated YARA rule viewer tabs transient and uniquely named so repeated generation from any action opens a new IDA tab instead of reusing a persistent `Created YARA rule` tab.
- Centralized YARA rule and string address formatting so selected instruction, selected range, selected basic block, and function outputs consistently use 16-digit addresses for 64-bit databases.
- Lazy-load `ida_domain` bindings in the bridge to keep command-line tests free of IDAPython SWIG import warnings until IDA database access is actually needed.
- Added a tag-driven GitHub Actions release workflow that builds and uploads an `hcli plugin install`-ready YarG ZIP asset.

### Fixed
- Fixed settings dialog state leakage where toggling GP or SP/BP master checkboxes could mutate saved settings even when the dialog was canceled.
- Fixed live IDA GUI cleanup to avoid calling `ida_domain.Database.close()`, preventing a `Close is available only when running as a library` console error after rule generation.
- Fixed plugin reload/unload cleanup so stale YarG UI hooks and registered actions are removed before local re-registration, preventing duplicate popup actions after iterative reloads.
- Fixed partial action-registration rollback so a failed registration does not leave already-registered YarG actions behind.
- Fixed `_is_ida_library_mode` environment check by calling `is_ida_library()` without arguments, preventing SWIG type mapping exceptions.
- Fixed function rule generation condition threshold to not exceed the total number of basic blocks for small functions.
- Added defensive fallback in rule formatting to output unformatted rules if `yara_x.Formatter` is missing or fails.

## [1.0.0] - 2026-06-07

### Added
- Integrated the new Hex-Rays `ida-plugin.json` metadata manifest for `ida-hcli` support.
- Added automatic validation and linting using `hcli plugin lint`.
- Migrated code querying layer to the modern `ida_domain` database API via a new bridge layer (`ida_domain_bridge.py`).
- Added compilation, validation, automated formatting, and post-format validation of generated YARA rules using `yara-x` (`yara_output.py`).
- Added a new PySide6 custom YARA rule visualization window (`rule_viewer.py`).
- Added complete YARA rule generation for selected instruction, selected range, selected basic block, and selected function actions.
- Added assembly comment blocks before generated strings with aligned raw-byte and disassembly columns.
- Configured automated GitHub Release note generation.

### Changed
- Major refactoring of action registration and lifecycle handling from global module imports to a structured `ActionsManager` and modern UI hooks.
- Upgraded the settings UI form and dialog layout from old custom forms to modern scrollable QT layouts in `forms/settings.py`.
- Modernized the code styling, linting rules, and imports using the `ruff` formatter.
- Refactored IDA lookups to avoid stale direct `idaapi`, `idautils`, and `idc` usage where modern APIs or `ida_domain` are available.
- Cleaned up documentation and configuration files to use generic system paths instead of hardcoded environment paths.
- Updated GitHub Actions to use Node 24 based `actions/checkout@v6` and `actions/setup-python@v6`.
- Pinned development tooling in `requirements-dev.txt` and made CI run Ruff, `compileall`, pytest, and HCLI plugin metadata linting.
- Removed stale `plyara` and `tabulate` dependencies in favor of internal rule rendering plus mandatory `yara-x` validation.

### Fixed
- Fixed Python `__ver_major__` and `__ver_minor__` re-export import definitions in `utils.py` to protect them from formatting optimizer deletion.
- Fixed selected range and selected basic block actions so they display complete YARA rules instead of standalone byte-string variables.
