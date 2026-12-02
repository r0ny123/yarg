import pytest
import yara_x

from yarg.yara_output import (
    YaraBytePattern,
    YaraInstructionComment,
    YaraOutputError,
    build_code_rule,
    build_function_rule,
    fixed_byte_count,
    pattern_matches,
    build_yara_rule,
    longest_fixed_run,
    pattern_atom_ok,
    render_byte_string,
    sanitize_identifier,
)


ANNOTATIONS = [
    YaraInstructionComment(0x401000, "558bec", "push rbp"),
    YaraInstructionComment(0x401003, "4889e5", "mov rbp, rsp"),
]


def test_render_byte_string_sanitizes_name_and_keeps_pattern():
    rendered = render_byte_string(YaraBytePattern("$code-at:401000", "558BEC"))

    assert rendered == "    $code_at_401000 = { 558BEC }"


def test_comments_include_raw_hex_and_disassembly_without_extra_columns():
    rendered = render_byte_string(YaraBytePattern("$code_at_00401000", "558BEC", ANNOTATIONS))

    assert "     * 401000 | 55 8B EC | push rbp" in rendered
    assert "     * 401003 | 48 89 E5 | mov rbp, rsp" in rendered
    assert "opcode" not in rendered.lower()
    assert "pattern bytes" not in rendered.lower()


def test_comment_hex_column_is_padded_to_align_separator():
    rendered = render_byte_string(
        YaraBytePattern(
            "$code_at_00401000",
            "488B4424388B00",
            [
                YaraInstructionComment(0x401000, "488b442438", "mov rax, qword ptr [rsp + 0x38]"),
                YaraInstructionComment(0x401005, "8b00", "mov eax, dword ptr [rax]"),
            ],
        )
    )

    assert "     * 401000 | 48 8B 44 24 38 | mov rax, qword ptr [rsp + 0x38]" in rendered
    assert "     * 401005 | 8B 00          | mov eax, dword ptr [rax]" in rendered


def test_generated_single_pattern_rule_is_formatted_and_compiles():
    rule = build_yara_rule(
        "generated rule",
        [YaraBytePattern("$code_at_00401000", "55??8BEC", ANNOTATIONS)],
        "$code_at_00401000",
    )

    assert "rule generated_rule" in rule
    assert "$code_at_00401000 = { 55 ?? 8B EC }" in rule
    assert "push rbp" in rule
    yara_x.compile(rule)


def test_selected_instruction_rule_is_complete_and_uses_single_string_condition():
    rule = build_code_rule(0x401000, "558BEC", ANNOTATIONS, 32, "code_at_", "instr")

    assert "rule generate_rule_instr_00401000" in rule
    assert "strings:" in rule
    assert "$code_at_00401000 = { 55 8B EC }" in rule
    assert "condition:" in rule
    assert "$code_at_00401000" in rule
    yara_x.compile(rule)


@pytest.mark.parametrize("rule_kind", ["instr", "bb"])
def test_single_address_code_rules_use_full_64_bit_address_names(rule_kind):
    rule = build_code_rule(0x140001000, "C3", ANNOTATIONS, 64, "code_at_", rule_kind)

    assert f"rule generate_rule_{rule_kind}_0000000140001000" in rule
    assert "$code_at_0000000140001000 = { C3 }" in rule
    assert "$code_at_40001000" not in rule
    yara_x.compile(rule)


def test_selected_range_rule_is_complete_not_raw_variable_only():
    rule = build_code_rule(0x401000, "558BEC", ANNOTATIONS, 32, "code_at_", "range", rule_end_ea=0x401006)

    assert "rule generate_rule_range_00401000_00401006" in rule
    assert "strings:" in rule
    assert "condition:" in rule
    assert "$code_at_00401000 = { 55 8B EC }" in rule
    assert rule.strip().endswith("}")
    yara_x.compile(rule)


def test_selected_range_rule_uses_full_64_bit_start_and_end_names():
    rule = build_code_rule(
        0x140001000,
        "558BEC",
        ANNOTATIONS,
        64,
        "code_at_",
        "range",
        rule_end_ea=0x140001006,
    )

    assert "rule generate_rule_range_0000000140001000_0000000140001006" in rule
    assert "$code_at_0000000140001000 = { 55 8B EC }" in rule
    assert "$code_at_40001000" not in rule
    yara_x.compile(rule)


def test_selected_basic_block_rule_is_complete_not_raw_variable_only():
    rule = build_code_rule(0x401020, "C3", [YaraInstructionComment(0x401020, "c3", "ret")], 32, "code_at_", "bb")

    assert "rule generate_rule_bb_00401020" in rule
    assert "strings:" in rule
    assert "condition:" in rule
    assert "$code_at_00401020 = { C3 }" in rule
    yara_x.compile(rule)


def test_function_rule_uses_32_bit_addresses_and_threshold_condition():
    rule = build_function_rule(
        0x401000,
        [(0x401000, "558BEC", ANNOTATIONS), (0x401010, "C3", [YaraInstructionComment(0x401010, "c3", "ret")])],
        32,
        "code_at_",
    )

    assert "rule generate_rule_fn_00401000" in rule
    assert "$code_at_00401000" in rule
    assert "$code_at_00401010" in rule
    assert "2 of ($code_at_*)" in rule
    yara_x.compile(rule)


def test_function_rule_uses_64_bit_addresses():
    rule = build_function_rule(
        0x140001000,
        [(0x140001000, "488BC1C3", [YaraInstructionComment(0x140001000, "488bc1c3", "mov rax, rcx")])],
        64,
        "code_at_",
    )

    assert "rule generate_rule_fn_0000000140001000" in rule
    assert "$code_at_0000000140001000" in rule
    assert "1 of ($code_at_*)" in rule
    yara_x.compile(rule)


def test_function_rule_keeps_distinct_64_bit_block_string_names():
    rule = build_function_rule(
        0x140001000,
        [
            (0x140001000, "C3", [YaraInstructionComment(0x140001000, "c3", "ret")]),
            (0x240001000, "90", [YaraInstructionComment(0x240001000, "90", "nop")]),
        ],
        64,
        "code_at_",
    )

    assert "$code_at_0000000140001000" in rule
    assert "$code_at_0000000240001000" in rule
    assert "$code_at_40001000" not in rule
    yara_x.compile(rule)


def test_validation_error_reports_yara_x_compile_failure():
    with pytest.raises(YaraOutputError, match="failed validation"):
        build_yara_rule("bad", [YaraBytePattern("$bad", "GG")], "$bad")


def test_identifier_sanitization_never_returns_invalid_empty_identifier():
    assert sanitize_identifier("!!!", "fallback") == "fallback"
    assert sanitize_identifier("123 name", "fallback") == "_123_name"


def test_build_yara_rule_falls_back_when_formatter_is_missing(monkeypatch):
    monkeypatch.setattr(yara_x, "Formatter", None)
    rule = build_yara_rule("test_rule", [YaraBytePattern("$str", "558BEC", ANNOTATIONS)], "$str")
    assert "rule test_rule" in rule
    assert "$str = { 558BEC }" in rule or "$str = { 55 8B EC }" in rule
    yara_x.compile(rule)


def test_build_yara_rule_falls_back_when_formatter_raises_exception(monkeypatch):
    class BadFormatter:
        def format(self, *args, **kwargs):
            raise ValueError("Formatting failed")

    monkeypatch.setattr(yara_x, "Formatter", BadFormatter)
    rule = build_yara_rule("test_rule", [YaraBytePattern("$str", "558BEC", ANNOTATIONS)], "$str")
    assert "rule test_rule" in rule
    yara_x.compile(rule)


def test_function_rule_threshold_caps_correctly_for_single_block():
    rule = build_function_rule(
        0x401000,
        [(0x401000, "558BEC", ANNOTATIONS)],
        32,
        "code_at_",
    )
    assert "1 of ($code_at_*)" in rule


def test_function_rule_threshold_caps_correctly_for_five_blocks():
    # 5 blocks: half_plus_one = (5 // 2) + 1 = 3
    # required = min(3 + 3 // 2, 5) = min(4, 5) = 4
    blocks = [
        (0x401000 + i * 0x10, f"9{i}", [YaraInstructionComment(0x401000 + i * 0x10, f"9{i}", "xchg")]) for i in range(5)
    ]
    rule = build_function_rule(0x401000, blocks, 32, "code_at_")
    assert "4 of ($code_at_*)" in rule


def test_longest_fixed_run_counts_contiguous_fixed_bytes():
    assert longest_fixed_run("558BEC") == 3
    assert longest_fixed_run("55??8BEC") == 2  # the 8B EC run; the 55 run is broken by ??
    assert longest_fixed_run("E8????") == 1
    assert longest_fixed_run("90") == 1


def test_longest_fixed_run_treats_alternation_groups_as_breaks():
    # A group yields no global atom, so it breaks the surrounding fixed run.
    assert longest_fixed_run("90(74??|0F84????)90") == 1
    assert longest_fixed_run("(EB??|E9????)") == 0
    # Fixed bytes adjacent to (but outside) the group still count.
    assert longest_fixed_run("8BEC(C0|C1)") == 2


def test_pattern_atom_ok_threshold():
    assert pattern_atom_ok("8BEC")  # 2-byte run
    assert not pattern_atom_ok("E8????")  # only a 1-byte opcode anchor
    assert not pattern_atom_ok("(EB??|E9????)")
    assert pattern_atom_ok("8B", min_atom=1)


# --- weighted block voting ------------------------------------------------------------------

STRONG = "558BEC83EC10894DFC8B45FC"  # 12 fixed bytes
WEAK = "C3"


def _blocks(*patterns):
    return [(0x401000 + 0x10 * i, pattern, []) for i, pattern in enumerate(patterns)]


def test_fixed_byte_count_ignores_wildcards_groups_and_jumps():
    assert fixed_byte_count("558BEC") == 3
    assert fixed_byte_count("55??EC4?") == 2
    assert fixed_byte_count("55(8B|89)EC[0-4]C3") == 3


def test_weighted_voting_keeps_strong_blocks_and_requires_a_majority():
    rule = build_function_rule(
        0x401000,
        _blocks(STRONG + "00", STRONG + "01", STRONG + "02", STRONG + "03", WEAK, "CC"),
        32,
        "code_at_",
        weighted_voting=True,
    )

    assert rule.count("$code_at_004010") == 4
    assert "$code_at_00401040" not in rule
    assert "3 of ($code_at_*)" in rule
    yara_x.compile(rule)


def test_weighted_voting_without_strong_blocks_uses_every_block_strictly():
    rule = build_function_rule(0x401000, _blocks("558BEC", WEAK), 32, "code_at_", weighted_voting=True)

    assert "$code_at_00401000" in rule
    assert "$code_at_00401010" in rule
    assert "2 of ($code_at_*)" in rule
    yara_x.compile(rule)


def test_unweighted_voting_is_the_default_and_keeps_every_block():
    blocks = _blocks(STRONG, WEAK)
    rule = build_function_rule(0x401000, blocks, 32, "code_at_")

    assert rule == build_function_rule(0x401000, blocks, 32, "code_at_", weighted_voting=False)
    assert "$code_at_00401010" in rule
    assert "2 of ($code_at_*)" in rule
    yara_x.compile(rule)


# --- listing above, one kept instruction per pattern line -----------------------------------


def _templated(*rows):
    return [
        YaraInstructionComment(0x401000 + i, raw, disassembly, template)
        for i, (template, raw, disassembly) in enumerate(rows)
    ]


def test_pattern_is_one_kept_instruction_per_line_with_the_jump_at_the_end():
    annotations = _templated(
        ("558BEC", "558bec", "push ebp"), ("", "90", "nop"), ("[0-5](74??|0F84????????)", "7405", "je 0x401020")
    )
    rule = build_code_rule(0x401000, "558BEC[0-5](74??|0F84????????)", annotations, 32, "code_at_", "block")

    lines = [line.strip() for line in rule.splitlines()]
    assert "55 8B EC  [0-5]" in lines
    assert "(74 ?? | 0F 84 ?? ?? ?? ??)" in lines
    yara_x.compile(rule)


def test_listing_shows_every_instruction_and_flags_the_skipped_ones():
    annotations = _templated(("558BEC", "558bec", "push ebp"), ("", "90", "nop"), ("[0-5]C3", "c3", "ret"))
    rule = build_code_rule(0x401000, "558BEC[0-5]C3", annotations, 32, "code_at_", "block")

    listing = [line.strip() for line in rule.splitlines() if line.strip().startswith("* ")]
    assert listing == [
        "* 401000 | 55 8B EC | push ebp",
        "* 401001 | 90       | nop       (skipped)",
        "* 401002 | C3       | ret",
    ]


def test_pattern_falls_back_to_one_line_when_templates_do_not_add_up():
    annotations = _templated(("558B", "558b", "push ebp"), ("EC", "ec", "mov ebp, esp"))
    rule = build_code_rule(0x401000, "558BECC3", annotations, 32, "code_at_", "block")

    assert "{ 55 8B EC C3 }" in rule
    assert "(skipped)" not in rule


# --- provenance and file-type guard ---------------------------------------------------------


def test_meta_is_rendered_and_escaped():
    rule = build_code_rule(
        0x401000,
        "558BEC",
        ANNOTATIONS,
        32,
        "code_at_",
        "instr",
        meta={"description": 'say "hi" \\ bye', "date": "2026-12-01"},
    )

    assert 'description = "say \\"hi\\" \\\\ bye"' in " ".join(rule.split())
    assert 'date = "2026-12-01"' in " ".join(rule.split())
    yara_x.compile(rule)


def test_guard_is_put_in_front_of_the_condition():
    code_rule = build_code_rule(0x401000, "558BEC", ANNOTATIONS, 32, "code_at_", "instr", guard="uint16(0) == 0x5A4D")
    function_rule = build_function_rule(
        0x401000, [(0x401000, "558BEC", ANNOTATIONS)], 32, "code_at_", guard="uint16(0) == 0x5A4D"
    )

    assert "uint16(0) == 0x5A4D and $code_at_00401000" in code_rule
    assert "uint16(0) == 0x5A4D and 1 of ($code_at_*)" in function_rule
    yara_x.compile(function_rule)


def test_pattern_matches_reports_matches_and_tolerates_bad_patterns():
    assert pattern_matches("558BEC", b"\x90\x55\x8b\xec")
    assert not pattern_matches("558BED", b"\x90\x55\x8b\xec")
    assert not pattern_matches("[0-4]55", b"\x55")


def test_trailing_jumps_are_aligned_in_one_column():
    annotations = _templated(
        ("55", "55", "push ebp"),
        ("[0-5]8B4508FFFF", "8b4508ffff", "mov"),
        ("[0-12]C3", "c3", "ret"),
        ("[0-4]90", "90", "nop"),
    )
    rule = build_code_rule(0x401000, "55[0-5]8B4508FFFF[0-12]C3[0-4]90", annotations, 32, "code_at_", "block")

    jump_columns = {line.index("[") for line in rule.splitlines() if line.rstrip().endswith("]")}
    assert len(jump_columns) == 1
    yara_x.compile(rule)


# --- multi-sample rules ---------------------------------------------------------------------


def test_consensus_keeps_strict_templates_when_every_sample_matches():
    from yarg.consensus import consensus_templates

    strict, loose = ["B805000000", "C3"], ["B8????????", "C3"]
    assert consensus_templates(strict, loose, [b"\xb8\x05\x00\x00\x00\xc3"]) == strict


def test_consensus_loosens_only_the_instruction_that_differs():
    from yarg.consensus import consensus_templates

    strict = ["B805000000", "BB07000000", "3BC3"]
    loose = ["B8????????", "BB????????", "3B(C?|D?|E?|F?)"]
    other = b"\xb8\x05\x00\x00\x00\xbb\x09\x00\x00\x00\x3b\xc3"
    assert consensus_templates(strict, loose, [other]) == ["B805000000", "BB????????", "3BC3"]


def test_consensus_reports_code_that_a_sample_does_not_share():
    from yarg.consensus import consensus_templates

    assert consensus_templates(["B805000000", "C3"], ["B8????????", "C3"], [b"\x90" * 16]) is None


def test_function_rule_can_refuse_to_fall_back_to_weak_blocks():
    with pytest.raises(YaraOutputError):
        build_function_rule(
            0x401000, _blocks("558BEC", WEAK), 32, "code_at_", weighted_voting=True, require_strong=True
        )


def test_fixed_byte_count_handles_nested_alternations():
    # 48 8D, then a stack-offset variant around a register alternation, then 48 89 C7.
    assert fixed_byte_count("488D(AC(24|64)????????|6C(24|64)??)4889C7") == 5


def test_identical_blocks_vote_once():
    rule = build_function_rule(0x401000, _blocks(STRONG, STRONG, STRONG + "90"), 32, "code_at_", weighted_voting=True)

    assert rule.count("$code_at_004010") == 2
    assert "2 of ($code_at_*)" in rule


def test_consensus_anchors_on_an_instruction_the_samples_share():
    from yarg.consensus import consensus_templates

    # mov eax, 5 / mov ebx, 7, anchored on the first. The other sample changes that constant,
    # so only the second instruction can anchor.
    strict = ["B805000000", "BB????????"]
    loose = ["B8????????", "BB????????"]
    anchors = ["B805000000", "BB07000000"]
    other = b"\xb8\x09\x00\x00\x00\xbb\x07\x00\x00\x00"
    assert consensus_templates(strict, loose, [other], anchors) == ["B8????????", "BB07000000"]
