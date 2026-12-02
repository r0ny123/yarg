# ruff: noqa: E402
"""Differential fuzz test for pattern generation.

Invariant: a pattern generated from a sequence of bytes must always *match* those exact
bytes. We verify this by translating the YARA hex pattern into a regular expression over
the instruction's hex dump (`?` -> one hex nibble, `(a|b|...)` -> alternation, literal hex
nibbles -> themselves) and requiring a full match. This catches both dropped/extra bytes
(length mismatch) and wrong concrete nibbles, regardless of how aggressively operands are
parameterized.
"""

import random
import re
import sys
import types
from unittest.mock import MagicMock

# Mock PySide6
for _m in ("PySide6", "PySide6.QtCore", "PySide6.QtGui", "PySide6.QtWidgets"):
    sys.modules[_m] = types.ModuleType(_m)

# Mock IDA modules. get_bitness() reads ida_ida at call time, so we reconfigure the mock
# per bitness inside the test.
_ida_ida = MagicMock()
sys.modules["ida_ida"] = _ida_ida
sys.modules["ida_kernwin"] = MagicMock()
sys.modules["ida_domain"] = MagicMock()

from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64

from yarg.builder import create_pattern_from_code, INTER_INSTRUCTION_GAP
from yarg.utils import SettingsDialog
from yarg.yara_output import pattern_atom_ok, longest_fixed_run, build_yara_rule, YaraBytePattern

_HEX = set("0123456789ABCDEFabcdef")


def _set_bitness(bits):
    _ida_ida.inf_is_64bit.return_value = bits == 64
    _ida_ida.inf_is_32bit_exactly.return_value = bits == 32


def _pattern_to_regex(pattern: str) -> str:
    out = []
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch in _HEX:
            out.append(ch.upper())
            i += 1
        elif ch == "?":
            out.append("[0-9A-F]")
            i += 1
        elif ch in "(|)":
            out.append(ch)
            i += 1
        elif ch == "[":
            # Parse a bounded jump token [m-n] and emit [0-9A-F]{2m,2n}.
            close = pattern.find("]", i)
            if close == -1:
                raise AssertionError(f"unclosed '[' in pattern {pattern!r}")
            token = pattern[i + 1 : close]
            if "-" not in token:
                raise AssertionError(f"unexpected '[' token {token!r} in pattern {pattern!r}")
            parts = token.split("-", 1)
            try:
                lo = int(parts[0])
                hi = int(parts[1])
            except ValueError as exc:
                raise AssertionError(f"non-integer jump bounds in {token!r}") from exc
            out.append(f"[0-9A-F]{{{2 * lo},{2 * hi}}}")
            i = close + 1
        else:
            raise AssertionError(f"unexpected character {ch!r} in pattern {pattern!r}")
    return "".join(out)


def _settings_variants():
    """A spread of settings: defaults, everything parameterized, and each address/offset mode."""
    variants = []

    base = SettingsDialog()
    variants.append(base)

    full = SettingsDialog()
    full.set_default_check_box_values()
    full.cGpRegistersParam.checked = True
    full.cSRegistersParam.checked = True
    full.cImmediateParam.checked = True
    full.cGpImmParam.checked = True
    full.cSImmParam.checked = True
    full.cGpDisplacementParam.checked = True
    full.cSDisplacementParam.checked = True
    full.cFoldSameLow4bit.checked = True
    full.cFoldSameHigh4bit.checked = True
    full.check_all_gp(True)
    full.check_all_sp(True)
    variants.append(full)

    for addr_mode in (0, 1, 2):
        for off_mode in (0, 1, 2):
            s = SettingsDialog()
            s.set_default_check_box_values()
            s.check_all_gp(True)
            s.check_all_sp(True)
            s.cGpRegistersParam.checked = True
            s.cSRegistersParam.checked = True
            s.address_parameterization_mode = addr_mode
            s.offset_parameterization_mode = off_mode
            variants.append(s)

    return variants


def test_generated_pattern_always_matches_source_bytes():
    rng = random.Random(0xBADC0DE)
    modes = {32: Cs(CS_ARCH_X86, CS_MODE_32), 64: Cs(CS_ARCH_X86, CS_MODE_64)}
    for md in modes.values():
        md.detail = True

    variants = _settings_variants()
    checked = 0

    for _ in range(4000):
        length = rng.randint(1, 15)
        code = bytes(rng.randint(0, 255) for _ in range(length))
        bits = rng.choice((32, 64))
        _set_bitness(bits)
        md = modes[bits]

        instrs = list(md.disasm(code, 0x401000))
        if not instrs:
            continue
        consumed_hex = "".join(i.bytes.hex().upper() for i in instrs)

        for settings in variants:
            result = create_pattern_from_code(md, code, 0x401000, settings)
            regex = _pattern_to_regex(result.pattern)
            assert re.fullmatch(regex, consumed_hex), (
                f"pattern does not match source bytes\n"
                f"  bitness={bits}\n"
                f"  bytes={consumed_hex}\n"
                f"  pattern={result.pattern}\n"
                f"  disasm={[f'{i.mnemonic} {i.op_str}'.strip() for i in instrs]}"
            )
            checked += 1

    # Sanity: the fuzzer actually exercised a meaningful number of cases.
    assert checked > 1000


# --- R1 (branch short/near encoding variants) and R6 (atom governor) ---------------------


def _patternize(code: bytes, settings: SettingsDialog, bits: int = 32) -> str:
    _set_bitness(bits)
    md = Cs(CS_ARCH_X86, CS_MODE_32 if bits == 32 else CS_MODE_64)
    md.detail = True
    return create_pattern_from_code(md, code, 0x401000, settings).pattern


def _branch_settings(branch: bool = True, governor: bool = False) -> SettingsDialog:
    s = SettingsDialog()
    s.cBranchEncodingVariants.checked = branch
    s.cAtomGovernor.checked = governor
    return s


def test_short_jcc_emits_short_and_near_alternation_when_enabled():
    # 74 05 = jz short (rel8) -> pair with the 0F 84 rel32 near form.
    assert _patternize(b"\x74\x05", _branch_settings(branch=True)) == "(74??|0F84????????)"


def test_short_jcc_keeps_single_encoding_when_disabled():
    assert _patternize(b"\x74\x05", _branch_settings(branch=False)) == "74??"


def test_near_jcc_pairs_with_short_form():
    # 0F 84 05 00 00 00 = jz near (rel32) -> pair with the 74 rel8 short form.
    pat = _patternize(b"\x0f\x84\x05\x00\x00\x00", _branch_settings(branch=True))
    assert pat.startswith("(0F84")
    assert pat.endswith("|74??)")


def test_short_jmp_pairs_with_near_form():
    assert _patternize(b"\xeb\x05", _branch_settings(branch=True)) == "(EB??|E9????????)"


def test_near_jmp_pairs_with_short_form():
    pat = _patternize(b"\xe9\x00\x00\x00\x00", _branch_settings(branch=True))
    assert pat.startswith("(E9")
    assert pat.endswith("|EB??)")


def test_branch_variant_suppressed_under_legacy_prefix():
    # 66 E9 05 00 = operand-size near jmp (rel16). The 0x66 prefix changes the counterpart's
    # length and is emitted outside the template, so no alternation may be grafted on.
    pat = _patternize(b"\x66\xe9\x05\x00", _branch_settings(branch=True))
    assert "(" not in pat
    assert pat.startswith("66E9")


def test_branch_variants_self_match_source_bytes():
    # The native branch must still match its own bytes even when an alternation is emitted.
    for code in (b"\x74\x05", b"\x0f\x84\x05\x00\x00\x00", b"\xeb\x05", b"\xe9\x00\x00\x00\x00"):
        pat = _patternize(code, _branch_settings(branch=True))
        consumed = code.hex().upper()
        assert re.fullmatch(_pattern_to_regex(pat), consumed), (code, pat)


def test_atom_governor_restores_anchor_for_otherwise_weak_block():
    # jmp short +2 ; mov ebx, eax  -> with branch + register parameterization the block has
    # no 2-byte fixed atom until the governor relocks one instruction to literal bytes.
    code = b"\xeb\x02\x89\xc3"

    off = SettingsDialog()
    off.set_default_check_box_values()
    off.cAtomGovernor.checked = False
    assert not pattern_atom_ok(_patternize(code, off))

    on = SettingsDialog()
    on.set_default_check_box_values()  # governor + branch variants enabled by default
    assert pattern_atom_ok(_patternize(code, on))


def test_atom_governor_leaves_single_instruction_untouched():
    # A lone short jump is a deliberate one-instruction selection; the governor must not
    # relock it just to manufacture an atom.
    on = SettingsDialog()
    on.set_default_check_box_values()
    pat = _patternize(b"\xeb\x05", on)
    assert pat == "(EB??|E9????????)"
    assert not pattern_atom_ok(pat)


# --- Step 1: REX.W precision (cRexOperandSizeFixed) -------------------------------------


def _rex_settings(rex_fixed: bool, wildcard_gp: bool = True) -> SettingsDialog:
    s = SettingsDialog()
    s.cRexOperandSizeFixed.checked = rex_fixed
    s.cGpRegistersParam.checked = wildcard_gp
    s.check_all_gp(wildcard_gp)
    # Keep branch/disp variants off so the REX template is the only thing under test.
    s.cBranchEncodingVariants.checked = False
    s.cStackDispSizeVariants.checked = False
    return s


_REG_ANY_RBP_DISP8 = "(45|4D|55|5D|65|6D|75|7D)"


def test_rex_is_literal_when_no_register_field_is_wildcarded():
    # 48 8B 45 FC = mov rax, qword ptr [rbp-4]. With every register field held, freeing a REX
    # extension bit would only admit a different register, so the byte stays literal.
    for rex_fixed in (True, False):
        assert _patternize(b"\x48\x8b\x45\xfc", _rex_settings(rex_fixed, wildcard_gp=False), bits=64) == "488B45FC"


def test_rex_frees_only_the_extension_bit_of_the_wildcarded_field():
    # The ModR/M reg field (rax) is wildcarded and the rbp base is held: only REX.R varies.
    pat = _patternize(b"\x48\x8b\x45\xfc", _rex_settings(True), bits=64)
    assert pat == f"(48|4C)8B{_REG_ANY_RBP_DISP8}FC"


def test_rex_w0_stays_w0_when_fixed():
    # 44 8B 45 FC = mov r8d, dword ptr [rbp-4]; REX=0x44 (W=0, R=1).
    pat = _patternize(b"\x44\x8b\x45\xfc", _rex_settings(True), bits=64)
    assert pat == f"(40|44)8B{_REG_ANY_RBP_DISP8}FC"


def test_rex_w_varies_with_the_registers_when_not_fixed():
    pat = _patternize(b"\x48\x8b\x45\xfc", _rex_settings(False), bits=64)
    assert pat == f"(40|44|48|4C)8B{_REG_ANY_RBP_DISP8}FC"


def test_rex_reg_reg_frees_r_and_b():
    # 48 89 C8 = mov rax, rcx: both ModR/M register fields are wildcarded, no SIB so X is held.
    assert _patternize(b"\x48\x89\xc8", _rex_settings(True), bits=64) == "(48|49|4C|4D)89(C?|D?|E?|F?)"


def test_rex_opcode_register_frees_b():
    # 41 50 = push r8: the register lives in the opcode's low bits, extended by REX.B.
    assert _patternize(b"\x41\x50", _rex_settings(True), bits=64) == "(40|41)(50|51|52|53|54|55|56|57)"


def test_register_opcode_wildcards_only_the_register_bits():
    # Bit 3 of a +r opcode selects the operation, so `push ebx` must never match a `pop`,
    # nor `mov bl, imm8` a `mov ebx, imm32`.
    s = _rex_settings(True)
    assert _patternize(b"\x53", s) == "(50|51|52|53|54|55|56|57)"
    assert _patternize(b"\x5b", s) == "(58|59|5A|5B|5C|5D|5E|5F)"
    assert _patternize(b"\xb3\x01", s) == "(B0|B1|B2|B3|B4|B5|B6|B7)01"


def test_register_opcode_is_literal_when_its_register_is_held():
    assert _patternize(b"\x53", _rex_settings(True, wildcard_gp=False)) == "53"
    # ebp is a stack register, which GP wildcarding does not cover.
    assert _patternize(b"\x55", _rex_settings(True)) == "55"


def test_rex_template_self_matches_source_bytes():
    for code in (b"\x48\x8b\x45\xfc", b"\x44\x8b\x45\xfc", b"\x48\x89\xc8", b"\x41\x50"):
        pat = _patternize(code, _rex_settings(True), bits=64)
        assert re.fullmatch(_pattern_to_regex(pat), code.hex().upper()), (code, pat)


# --- Step 2: stack-frame disp8<->disp32 size variants (cStackDispSizeVariants) ----------


def _disp_settings(variants: bool = True, wildcard_disp: bool = True) -> SettingsDialog:
    s = SettingsDialog()
    s.cStackDispSizeVariants.checked = variants
    s.cBranchEncodingVariants.checked = False
    s.cRexOperandSizeFixed.checked = False
    # Stack-displacement wildcarding is gated by cSDisplacementParam.
    s.cSDisplacementParam.checked = wildcard_disp
    s.cGpDisplacementParam.checked = wildcard_disp
    return s


def test_rbp_disp8_emits_disp32_mod10_alternate():
    # mov dword ptr [ebp-4], eax = 89 45 FC (mod=01, disp8). Alternate flips to mod=10
    # (45 -> 85) and widens the displacement to four wildcard bytes.
    assert _patternize(b"\x89\x45\xfc", _disp_settings(), bits=32) == "89(45??|85????????)"


def test_literal_displacement_gets_no_size_variant():
    # A held displacement has one canonical size, so only a wildcarded one is paired.
    assert _patternize(b"\x89\x45\xfc", _disp_settings(wildcard_disp=False), bits=32) == "8945FC"


def test_rsp_sib_disp8_keeps_sib_byte_and_flips_mod():
    # mov eax, dword ptr [esp+8] = 8B 44 24 08 (SIB base=esp, mod=01). The SIB byte (24)
    # is unchanged; only the ModRM mod flips and the displacement widens.
    assert _patternize(b"\x8b\x44\x24\x08", _disp_settings(), bits=32) == "8B(4424??|8424????????)"


def test_rbp_disp32_emits_disp8_alternate_when_in_int8_range():
    # mov eax, dword ptr [ebp-4] = 8B 85 FC FF FF FF (mod=10, disp32 = -4, fits int8).
    assert _patternize(b"\x8b\x85\xfc\xff\xff\xff", _disp_settings(), bits=32) == "8B(85????????|45??)"


def test_rbp_disp32_out_of_int8_range_still_pairs_with_disp8():
    # [ebp+0x200]: the displacement is wildcarded, so a smaller frame's disp8 slot must match too.
    assert _patternize(b"\x8b\x85\x00\x02\x00\x00", _disp_settings(), bits=32) == "8B(85????????|45??)"


def test_non_stack_base_gets_no_disp_variant():
    # [ecx+4] is a GP base, not a stack-frame access; no disp size variant is emitted.
    assert _patternize(b"\x8b\x41\x04", _disp_settings(), bits=32) == "8B41??"


def test_disp_variant_disabled_keeps_single_encoding():
    assert _patternize(b"\x89\x45\xfc", _disp_settings(variants=False), bits=32) == "8945??"


def test_rex_and_disp_variant_compose():
    # 48 89 45 FC = mov [rbp-4], rax. Registers are held, so REX is literal; the disp variant
    # wraps the mem tail independently.
    s = _disp_settings()
    s.cRexOperandSizeFixed.checked = True
    assert _patternize(b"\x48\x89\x45\xfc", s, bits=64) == "4889(45??|85????????)"


def test_disp_variants_self_match_source_bytes():
    cases = [
        (b"\x89\x45\xfc", 32),
        (b"\x8b\x44\x24\x08", 32),
        (b"\x8b\x85\xfc\xff\xff\xff", 32),
        (b"\x48\x89\x45\xfc", 64),
    ]
    for code, bits in cases:
        pat = _patternize(code, _disp_settings(), bits=bits)
        assert re.fullmatch(_pattern_to_regex(pat), code.hex().upper()), (code, pat)


# --- Review regressions: alternates must be valid YARA and the correct width --------------


def _compiles(pattern: str) -> None:
    # build_yara_rule runs yara_x.compile (plus a format round-trip); raises YaraOutputError
    # if the pattern is not valid YARA. The self-match check alone never exercises this.
    build_yara_rule("regression_rule", [YaraBytePattern("$code", pattern)], "$code")


def test_rex_alternation_is_whole_byte_and_compiles():
    # A partial REX nibble must enumerate whole bytes (48|4C), not a nibble literal plus a
    # nibble alternation 4(8|C), which is invalid YARA and is rejected by yara_x.compile.
    pat = _patternize(b"\x48\x8b\x45\xfc", _rex_settings(True), bits=64)
    assert pat.startswith("(48|4C)8B")
    _compiles(pat)


def test_short_jcc_near_variant_matches_full_rel32_encoding():
    # P2: the near Jcc counterpart needs a 4-byte rel32 displacement (8 nibbles), so the
    # alternation must match the actual 0F 8x rel32 encoding rather than stopping two bytes early.
    pat = _patternize(b"\x74\x05", _branch_settings(branch=True))
    assert pat == "(74??|0F84????????)"
    rx = _pattern_to_regex(pat)
    assert re.fullmatch(rx, "7405")  # short (rel8) source
    assert re.fullmatch(rx, "0F8412345678")  # near (rel32) encoding, 6 bytes


def test_short_jmp_near_variant_matches_full_rel32_encoding():
    pat = _patternize(b"\xeb\x05", _branch_settings(branch=True))
    assert pat == "(EB??|E9????????)"
    rx = _pattern_to_regex(pat)
    assert re.fullmatch(rx, "EB05")  # short
    assert re.fullmatch(rx, "E912345678")  # near E9 rel32, 5 bytes


def test_longest_fixed_run_skips_jump_tokens():
    # The atom metric must treat a [m-n] jump as a break, not count its characters as bytes.
    assert longest_fixed_run("90[0-4]90") == 1
    assert longest_fixed_run("8BEC[0-4]90") == 2
    assert not pattern_atom_ok("90[0-4]90")
    assert pattern_atom_ok("8BEC[0-4]90")


def test_featured_blocks_compile_as_yara():
    # The self-match invariant never exercises yara_x; compile a spread of fully-featured
    # multi-instruction blocks (those with an atom) so malformed alternates are caught broadly.
    rng = random.Random(0x5EED)
    modes = {32: Cs(CS_ARCH_X86, CS_MODE_32), 64: Cs(CS_ARCH_X86, CS_MODE_64)}
    for md in modes.values():
        md.detail = True
    s = SettingsDialog()
    s.set_default_check_box_values()
    s.cInterInstructionGaps.checked = True  # exercise jump tokens too
    compiled = 0
    for _ in range(300):
        bits = rng.choice((32, 64))
        _set_bitness(bits)
        code = bytes(rng.randint(0, 255) for _ in range(rng.randint(2, 12)))
        if not list(modes[bits].disasm(code, 0x401000)):
            continue
        pat = create_pattern_from_code(modes[bits], code, 0x401000, s).pattern
        if not pattern_atom_ok(pat):
            continue  # YARA legitimately rejects atomless strings; not what we're testing here
        _compiles(pat)
        compiled += 1
    assert compiled > 50


# --- R5: inter-instruction gap wildcards (cInterInstructionGaps) --------------------------

_GAP = f"[0-{INTER_INSTRUCTION_GAP}]"


def _gap_settings(gaps: bool = True) -> SettingsDialog:
    """Minimal settings for gap tests: no extra parameterization so patterns are deterministic."""
    s = SettingsDialog()
    s.cInterInstructionGaps.checked = gaps
    s.cBranchEncodingVariants.checked = False
    s.cStackDispSizeVariants.checked = False
    s.cRexOperandSizeFixed.checked = False
    s.cAtomGovernor.checked = False
    return s


def test_gap_on_inserts_token_between_instructions():
    # Three 1-byte instructions: NOP NOP NOP (90 90 90).
    # With gaps on the pattern should be "90[0-4]90[0-4]90" — token between each pair, not at ends.
    pat = _patternize(b"\x90\x90\x90", _gap_settings(gaps=True), bits=32)
    assert pat == f"90{_GAP}90{_GAP}90", repr(pat)
    # Token appears between instructions, not at start or end.
    assert not pat.startswith("[")
    assert not pat.endswith("]")
    # Exactly two gap tokens for three instructions.
    assert pat.count(_GAP) == 2


def test_gap_off_produces_no_token():
    # Gaps off: pattern is byte-identical to today (no '[' at all).
    pat = _patternize(b"\x90\x90\x90", _gap_settings(gaps=False), bits=32)
    assert pat == "909090"
    assert "[" not in pat


def test_gap_single_instruction_no_token():
    # A single instruction must never get a gap token regardless of the setting.
    pat = _patternize(b"\x90", _gap_settings(gaps=True), bits=32)
    assert "[" not in pat


def test_gap_pattern_self_matches_gapless_source():
    # The gapless source hex must full-match the gapped pattern (gap=0 via {0,...}).
    # 3-instruction block: NOP, NOP, NOP.
    code = b"\x90\x90\x90"
    pat = _patternize(code, _gap_settings(gaps=True), bits=32)
    source_hex = code.hex().upper()
    regex = _pattern_to_regex(pat)
    assert re.fullmatch(regex, source_hex), (pat, regex, source_hex)


def test_gapped_rule_compiles_via_yara_x():
    # A YARA rule containing a [0-4] jump token must compile without error.
    code = b"\x90\x90\x90"
    pat = _patternize(code, _gap_settings(gaps=True), bits=32)
    # Sanity: pattern actually has the gap token.
    assert _GAP in pat
    rule = build_yara_rule(
        "test_gap_rule",
        [YaraBytePattern("$gap_test", pat)],
        "$gap_test",
    )
    assert "test_gap_rule" in rule


def test_annotation_templates_add_up_to_the_pattern():
    code = b"\x55\x8b\xec\x74\x05\x8b\x45\x08\xc3"
    for gaps in (False, True):
        md = Cs(CS_ARCH_X86, CS_MODE_32)
        md.detail = True
        _set_bitness(32)
        result = create_pattern_from_code(md, code, 0x401000, _gap_settings(gaps=gaps))
        assert "".join(annotation.template for annotation in result.annotations) == result.pattern


# --- skipped instructions -------------------------------------------------------------------


def _skip_pattern(code: bytes, skip, gaps: bool = False):
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    _set_bitness(32)
    return create_pattern_from_code(md, code, 0x401000, _gap_settings(gaps=gaps), skip=skip)


# push ebp; mov ebp, esp; nop; nop; mov eax, [ebp+8]; ret
_SKIP_CODE = b"\x55\x8b\xec\x90\x90\x8b\x45\x08\xc3"


def test_a_skipped_run_becomes_one_jump_between_its_neighbours():
    result = _skip_pattern(_SKIP_CODE, [False, False, True, True, False, False])
    # Two skipped bytes plus the slack of 4.
    assert result.pattern == "558BEC[0-6]8B4508C3"
    assert [annotation.template for annotation in result.annotations] == ["55", "8BEC", "", "", "[0-6]8B4508", "C3"]


def test_skipped_instructions_at_either_end_leave_no_jump():
    result = _skip_pattern(_SKIP_CODE, [True, False, False, False, False, True])
    assert result.pattern == "8BEC90908B4508"
    assert not result.pattern.startswith("[") and not result.pattern.endswith("]")


def test_skipping_composes_with_inter_instruction_gaps():
    result = _skip_pattern(_SKIP_CODE, [False, False, True, True, False, False], gaps=True)
    assert result.pattern == f"55{_GAP}8BEC[0-6]8B4508{_GAP}C3"
    assert "][" not in result.pattern


def test_skipping_everything_is_ignored():
    assert _skip_pattern(_SKIP_CODE, [True] * 6).pattern == _skip_pattern(_SKIP_CODE, None).pattern


def test_skipped_patterns_still_match_their_source_and_compile():
    rng = random.Random(0xA11CE)
    for _ in range(200):
        skip = [rng.random() < 0.4 for _ in range(6)]
        result = _skip_pattern(_SKIP_CODE, skip)
        assert re.fullmatch(_pattern_to_regex(result.pattern), _SKIP_CODE.hex().upper()) or any(skip[:1] + skip[-1:])
        assert re.search(_pattern_to_regex(result.pattern), _SKIP_CODE.hex().upper()), (skip, result.pattern)
        assert "".join(annotation.template for annotation in result.annotations) == result.pattern


def test_generic_flags_mark_branches_and_instructions_without_fixed_bytes():
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    _set_bitness(32)
    settings = SettingsDialog()
    settings.set_default_check_box_values()
    # mov eax, ecx; cmp eax, 0x12345678; jz +5; call +0
    code = b"\x8b\xc1\x3d\x78\x56\x34\x12\x74\x05\xe8\x00\x00\x00\x00"
    assert create_pattern_from_code(md, code, 0x401000, settings).generic == [True, False, True, True]


def test_loosened_settings_leave_the_original_untouched():
    from yarg.builder import loosened_settings

    settings = SettingsDialog()
    settings.set_default_check_box_values()
    before = {name: control.checked for name, control in settings._named_controls()}, list(settings.gp_regs)
    loose = loosened_settings(settings)

    assert loose.cImmediateParam.checked and loose.cSRegistersParam.checked and loose.sp_regs
    assert before == ({name: control.checked for name, control in settings._named_controls()}, list(settings.gp_regs))


def test_split_code_cuts_long_code_on_instruction_boundaries():
    from yarg.builder import split_code

    md = Cs(CS_ARCH_X86, CS_MODE_32)
    code = b"\x8b\x45\x08" * 5 + b"\xc3"  # five 3-byte instructions and a ret
    pieces = split_code(md, code, 0x401000, limit=2)

    assert [address for address, _ in pieces] == [0x401000, 0x401006, 0x40100C]
    assert b"".join(piece for _, piece in pieces) == code
    assert split_code(md, code, 0x401000) == [(0x401000, code)]


def test_gap_default_is_off_in_set_default():
    # set_default_check_box_values() must NOT enable cInterInstructionGaps (opt-in only).
    s = SettingsDialog()
    s.set_default_check_box_values()
    assert not s.cInterInstructionGaps.checked


def test_gap_invariant_fuzz_self_match():
    # Focused fuzz: with gaps enabled, a generated pattern must still full-match the
    # gapless source bytes (gap=0 path through the {0,2*K} quantifier).
    rng = random.Random(0xDEADBEEF)
    md32 = Cs(CS_ARCH_X86, CS_MODE_32)
    md32.detail = True
    md64 = Cs(CS_ARCH_X86, CS_MODE_64)
    md64.detail = True

    s = _gap_settings(gaps=True)
    checked = 0

    for _ in range(300):
        length = rng.randint(2, 8)
        code = bytes(rng.randint(0, 255) for _ in range(length))
        bits = rng.choice((32, 64))
        _set_bitness(bits)
        md = md32 if bits == 32 else md64

        instrs = list(md.disasm(code, 0x401000))
        if len(instrs) < 2:
            continue  # need at least 2 instructions to exercise the gap path
        consumed_hex = "".join(i.bytes.hex().upper() for i in instrs)

        result = create_pattern_from_code(md, code, 0x401000, s)
        assert _GAP in result.pattern, f"no gap in pattern for {consumed_hex}: {result.pattern}"
        regex = _pattern_to_regex(result.pattern)
        assert re.fullmatch(regex, consumed_hex), (
            f"gapped pattern does not match source bytes\n"
            f"  bitness={bits}\n"
            f"  bytes={consumed_hex}\n"
            f"  pattern={result.pattern}\n"
            f"  regex={regex}\n"
            f"  disasm={[f'{i.mnemonic} {i.op_str}'.strip() for i in instrs]}"
        )
        checked += 1

    assert checked > 50, f"too few cases checked: {checked}"


def _gp_settings(**flags) -> SettingsDialog:
    s = _rex_settings(rex_fixed=True)
    for name, value in flags.items():
        if name.endswith("_mode"):
            setattr(s, name, value)
        else:
            getattr(s, name).checked = value
    return s


def test_rotate_by_cl_keeps_the_operation():
    # ror eax, cl: /1 selects ROR and CL happens to be register 1.
    assert _patternize(bytes.fromhex("D3C8"), _gp_settings(), 64) == "D3(C8|C9|CA|CB|CC|CD|CE|CF)"


def test_absolute_address_through_sib_masks_the_address_not_the_sib():
    # mov eax, [0x12345678]
    pattern = _patternize(bytes.fromhex("8B042578563412"), _gp_settings(address_parameterization_mode=0), 64)
    assert pattern.endswith("25????????")


def test_teb_offset_stays_literal():
    # mov rax, gs:[0x30] and mov eax, fs:[0x30]
    assert _patternize(bytes.fromhex("65488B042530000000"), _gp_settings(), 64).endswith("2530000000")
    assert _patternize(bytes.fromhex("64A130000000"), _gp_settings(), 32) == "64A130000000"


def test_register_constant_option_covers_opcode_embedded_registers():
    s = _gp_settings(cGpImmParam=True, cGpRegistersParam=False)
    s.check_all_gp(False)
    # mov eax, 0x11223344 as B8 and as C7 /0, then add eax, 0x11223344
    assert _patternize(bytes.fromhex("B844332211"), s, 64) == "B8????????"
    assert _patternize(bytes.fromhex("C7C044332211"), s, 64) == "C7C0????????"
    assert _patternize(bytes.fromhex("0544332211"), s, 64) == "05????????"


def test_rex_only_byte_registers_are_wildcarded():
    # mov sil, al: without the fix SIL is not recognised and the byte stays C6.
    pattern = _patternize(bytes.fromhex("4088C6"), _gp_settings(), 64)
    assert "C6" not in pattern and re.fullmatch(_pattern_to_regex(pattern), "4088C6")


def test_last_instruction_does_not_admit_a_longer_encoding():
    import yara_x

    def matches(pattern, data):
        rules = yara_x.compile(f"rule r {{ strings: $a = {{ {pattern} }} condition: $a at 0 }}")
        return bool(rules.scan(bytes.fromhex(data)).matching_rules)

    # mov eax, [rcx+8] must not match mov eax, [rsp+8] (rm=100 adds a SIB byte) ...
    modrm = _patternize(bytes.fromhex("8B4108"), _gp_settings(), 64)
    assert matches(modrm, "8B4108") and matches(modrm, "8B5A08") and not matches(modrm, "8B442408")
    # ... nor mov eax, [rcx+rdx] match mov eax, [rdx+0x11223344] (base=101 adds a disp32).
    sib = _patternize(bytes.fromhex("8B0411"), _gp_settings(), 64)
    assert matches(sib, "8B0411") and matches(sib, "8B041A") and not matches(sib, "8B041544332211")
    # Mid-pattern the compact form stays: the next instruction pins the length.
    assert _patternize(bytes.fromhex("8B4108C3"), _gp_settings(), 64).startswith("8B(4?|5?|6?|7?)")
