import io
import re
from dataclasses import dataclass
from typing import Iterable, Mapping, Sequence

import yara_x


YARA_IDENTIFIER_RE = re.compile(r"[^A-Za-z0-9_]")

# Fixed bytes a basic block needs to vote in a weighted function rule. A majority of such blocks
# gave no false positives on ~1,900 unrelated binaries; weaker blocks or a lower bar did.
STRONG_BLOCK_FIXED_BYTES = 8


class YaraOutputError(Exception):
    """Raised when generated YARA output cannot be rendered or compiled."""


@dataclass(frozen=True)
class YaraInstructionComment:
    ea: int
    raw_bytes: str
    disassembly: str
    # This instruction's share of the hex pattern, including a leading jump token.
    template: str = ""


@dataclass(frozen=True)
class YaraBytePattern:
    name: str
    pattern: str
    annotations: Sequence[YaraInstructionComment] = ()


def sanitize_identifier(value: str, fallback: str) -> str:
    identifier = YARA_IDENTIFIER_RE.sub("_", value.strip())

    if not identifier.strip("_"):
        identifier = fallback

    if identifier[0].isdigit():
        identifier = f"_{identifier}"

    return identifier


def sanitize_string_identifier(value: str, fallback: str) -> str:
    identifier = sanitize_identifier(value.lstrip("$"), fallback)
    return f"${identifier}"


def _compact_hex(value: str) -> str:
    return re.sub(r"\s+", "", value).lower()


def _spaced_hex(value: str) -> str:
    compact = _compact_hex(value).upper()
    return " ".join(compact[i : i + 2] for i in range(0, len(compact), 2))


def _safe_comment_text(value: str) -> str:
    return value.replace("*/", "* /").strip()


def longest_fixed_run(pattern: str) -> int:
    """Length, in bytes, of the longest run of fully-fixed bytes in a YARA hex pattern.

    Approximates the strongest *atom* YARA can extract for fast Aho-Corasick prefiltering.
    A byte containing ``?``, an alternation group ``(...)``, or a jump token ``[m-n]`` all
    break the run: none yields a single fixed substring usable as a global atom. A pattern
    whose longest run is below ~2 bytes forces YARA into a slow full scan (and may be rejected
    as too generic).
    """
    best = current = 0
    i, n = 0, len(pattern)
    while i < n:
        if pattern[i] == "(":
            depth = 1
            i += 1
            while i < n and depth:
                depth += (pattern[i] == "(") - (pattern[i] == ")")
                i += 1
            current = 0
            continue
        if pattern[i] == "[":
            close = pattern.find("]", i)
            i = close + 1 if close != -1 else i + 1
            current = 0
            continue
        byte = pattern[i : i + 2]
        i += 2
        if len(byte) == 2 and "?" not in byte:
            current += 1
            best = max(best, current)
        else:
            current = 0
    return best


def pattern_atom_ok(pattern: str, min_atom: int = 2) -> bool:
    """Whether ``pattern`` has a fixed-byte run long enough to anchor an efficient YARA atom."""
    return longest_fixed_run(pattern) >= min_atom


def fixed_byte_count(pattern: str) -> int:
    """Number of fully-fixed bytes in a YARA hex pattern, outside alternation groups and jumps."""
    flat = re.sub(r"\[[^\]]*\]", "", pattern)
    # Alternations nest (a stack-offset variant around a register alternation): strip inside out.
    while (stripped := re.sub(r"\([^()]*\)", "", flat)) != flat:
        flat = stripped
    return sum("?" not in flat[i : i + 2] for i in range(0, len(flat) - 1, 2))


def render_instruction_comments(annotations: Sequence[YaraInstructionComment], mark_skipped: bool = False) -> str:
    """The original code as an ``address | bytes | disassembly`` table in a block comment.

    With ``mark_skipped``, instructions that have no part in the pattern are flagged.
    """
    if not annotations:
        return ""

    addresses = [f"{annotation.ea:X}" for annotation in annotations]
    raw_bytes = [_spaced_hex(str(annotation.raw_bytes)) for annotation in annotations]
    disassembly = [_safe_comment_text(str(annotation.disassembly)) for annotation in annotations]
    widths = [max(map(len, column)) for column in (addresses, raw_bytes, disassembly)]

    lines = ["    /*"]
    for annotation, address, raw, text in zip(annotations, addresses, raw_bytes, disassembly):
        row = f"     * {address:<{widths[0]}} | {raw:<{widths[1]}} | {text}"
        if mark_skipped and not annotation.template:
            row = f"{row:<{len(row) - len(text) + widths[2]}}  (skipped)"
        lines.append(row)

    lines.append("     */")
    return "\n".join(lines)


_HEX_TOKEN_RE = re.compile(r"\[\d+-\d+\]|[()|]|[0-9A-Fa-f?]{2}")


def _instruction_rows(pattern: YaraBytePattern) -> str | None:
    """The pattern body, one kept instruction per line with the jump to the next at the end of the line.

    ``None`` unless the per-instruction templates add up to the pattern.
    """
    annotations = pattern.annotations
    if not annotations or "".join(annotation.template for annotation in annotations) != pattern.pattern.strip():
        return None

    rows: list[list[str]] = []
    for annotation in annotations:
        if not annotation.template:
            continue
        jump, body = "", annotation.template
        if body.startswith("["):
            end = body.index("]") + 1
            jump, body = body[:end], body[end:]
        if jump and rows:
            rows[-1][1] = jump
        rows.append([" ".join(_HEX_TOKEN_RE.findall(body)), ""])

    return "\n".join(f"      {hex_part} {jump}".rstrip() for hex_part, jump in rows)


def render_byte_string(pattern: YaraBytePattern) -> str:
    name = sanitize_string_identifier(pattern.name, "pattern")
    byte_pattern = pattern.pattern.strip()

    if not byte_pattern:
        raise YaraOutputError(f"YARA string {name} has an empty byte pattern")

    rows = _instruction_rows(pattern)
    comments = render_instruction_comments(pattern.annotations, mark_skipped=rows is not None)
    rendered = f"    {name} = {{\n{rows}\n    }}" if rows is not None else f"    {name} = {{ {byte_pattern} }}"
    return f"{comments}\n{rendered}" if comments else rendered


def _render_meta(meta: Mapping[str, str] | None) -> str:
    if not meta:
        return ""
    lines = []
    for key, value in meta.items():
        escaped = str(value).replace("\\", "\\\\").replace('"', '\\"')
        lines.append(f'    {sanitize_identifier(key, "note")} = "{escaped}"')
    return "  meta:\n" + "\n".join(lines) + "\n\n"


def render_rule_source(
    rule_name: str, patterns: Sequence[YaraBytePattern], condition: str, meta: Mapping[str, str] | None = None
) -> str:
    safe_rule_name = sanitize_identifier(rule_name, "generated_rule")
    condition = condition.strip()

    if not patterns:
        raise YaraOutputError("Cannot build a YARA rule without strings")

    if not condition:
        raise YaraOutputError("Cannot build a YARA rule without a condition")

    strings = "\n".join(render_byte_string(pattern) for pattern in patterns)

    return f"rule {safe_rule_name} {{\n{_render_meta(meta)}  strings:\n{strings}\n\n  condition:\n    {condition}\n}}\n"


def format_yara_source(source: str) -> str:
    try:
        formatter_cls = getattr(yara_x, "Formatter", None)
        if formatter_cls is None:
            return source
        output = io.StringIO()
        formatter_cls().format(io.StringIO(source), output)
        return output.getvalue()
    except Exception:
        return source


def validate_yara_source(source: str) -> None:
    try:
        yara_x.compile(source)
    except yara_x.CompileError as exc:
        raise YaraOutputError(f"Generated YARA rule failed validation: {exc}") from exc


def pattern_matches(pattern: str, data: bytes) -> bool:
    """Whether a bare hex pattern compiles and matches ``data``."""
    try:
        rules = yara_x.compile(f"rule probe {{ strings: $a = {{ {pattern} }} condition: $a }}")
    except yara_x.CompileError:
        return False
    return bool(rules.scan(data).matching_rules)


def rule_matches(source: str, data: bytes) -> bool:
    """Whether a complete rule matches ``data``."""
    return bool(yara_x.compile(source).scan(data).matching_rules)


_TRAILING_JUMP_LINE_RE = re.compile(r"^(?P<body>\s+\S.*?) (?P<jump>\[\d+-\d+\])$")


def _align_trailing_jumps(source: str) -> str:
    """Line up the jump that ends a pattern line in one column per hex string."""
    lines = source.split("\n")
    start = 0
    while start < len(lines):
        if not lines[start].rstrip().endswith("= {"):
            start += 1
            continue
        end = next((i for i in range(start + 1, len(lines)) if lines[i].strip() == "}"), len(lines))
        matches = {i: m for i in range(start + 1, end) if (m := _TRAILING_JUMP_LINE_RE.match(lines[i]))}
        width = max((len(m["body"]) for m in matches.values()), default=0)
        for i, m in matches.items():
            lines[i] = f"{m['body']:<{width}}  {m['jump']}"
        start = end + 1
    return "\n".join(lines)


def build_yara_rule(
    rule_name: str,
    patterns: Sequence[YaraBytePattern],
    condition: str,
    meta: Mapping[str, str] | None = None,
    guard: str = "",
) -> str:
    """Render, validate and format a rule; ``guard`` is a file-type check put in front of the condition."""
    if guard:
        condition = f"{guard} and {condition}"
    source = render_rule_source(rule_name, patterns, condition, meta)
    validate_yara_source(source)

    formatted = _align_trailing_jumps(format_yara_source(source))
    try:
        validate_yara_source(formatted)
        return formatted
    except YaraOutputError:
        return source


def address_width_for_bitness(bitness: int) -> int:
    return 16 if bitness == 64 else 8


def format_rule_address(ea: int, bitness: int) -> str:
    return f"{ea:0{address_width_for_bitness(bitness)}X}"


def build_code_rule(
    rule_ea: int,
    pattern: str,
    annotations: Sequence[YaraInstructionComment],
    bitness: int,
    var_prefix: str,
    rule_kind: str,
    rule_end_ea: int | None = None,
    meta: Mapping[str, str] | None = None,
    guard: str = "",
) -> str:
    formatted_start = format_rule_address(rule_ea, bitness)
    string_name = f"{var_prefix}{formatted_start}"
    safe_kind = sanitize_identifier(rule_kind, "code")
    rule_name = f"generate_rule_{safe_kind}_{formatted_start}"

    if rule_end_ea is not None:
        rule_name = f"{rule_name}_{format_rule_address(rule_end_ea, bitness)}"

    return build_yara_rule(
        rule_name,
        [YaraBytePattern(string_name, pattern, annotations)],
        sanitize_string_identifier(string_name, "code_at"),
        meta,
        guard,
    )


def build_function_rule(
    rule_ea: int,
    block_patterns: Iterable[tuple[int, str, Sequence[YaraInstructionComment]]],
    bitness: int,
    var_prefix: str,
    weighted_voting: bool = False,
    meta: Mapping[str, str] | None = None,
    guard: str = "",
    require_strong: bool = False,
) -> str:
    """One string per basic block and an "N of them" condition.

    ``require_strong`` refuses a function without a strong block instead of falling back to
    every block: patterns loosened to fit several samples are too generic to carry a rule.
    """
    # Identical strings match at the same offsets and would each count as a vote.
    unique: dict[str, tuple[int, Sequence[YaraInstructionComment]]] = {}
    for block_ea, pattern, annotations in block_patterns:
        unique.setdefault(pattern, (block_ea, annotations))
    all_patterns = [
        YaraBytePattern(f"{var_prefix}{format_rule_address(block_ea, bitness)}", pattern, annotations)
        for pattern, (block_ea, annotations) in unique.items()
    ]

    half_plus_one = (len(all_patterns) // 2) + 1
    patterns = all_patterns
    required = min(half_plus_one + half_plus_one // 2, len(patterns))

    if weighted_voting:
        strong = [p for p in all_patterns if fixed_byte_count(p.pattern) >= STRONG_BLOCK_FIXED_BYTES]
        if strong:
            patterns = strong
            required = len(strong) // 2 + 1
        elif require_strong:
            raise YaraOutputError(
                f"No basic block shared by the samples keeps {STRONG_BLOCK_FIXED_BYTES} or more fixed bytes; "
                "a rule from what is left would match unrelated files"
            )

    condition = f"{required} of (${sanitize_identifier(var_prefix, 'code_at')}*)"
    rule_name = f"generate_rule_fn_{format_rule_address(rule_ea, bitness)}"

    return build_yara_rule(rule_name, patterns, condition, meta, guard)
