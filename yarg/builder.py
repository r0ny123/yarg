import re
from copy import copy
from collections.abc import Sequence
from dataclasses import dataclass, field, replace
from struct import unpack

from capstone import Cs
from capstone.x86_const import X86_OP_REG

from .operand import OperandParameterizer, is_wildcarded
from .utils import (
    TEMPLATE_SYMBOL,
    WILDCARD_BYTE,
    SettingsDialog,
    generate_8bit_pattern_2_0_any,
    get_bitness,
    mask_keeping_tail,
)
from .yara_output import YaraInstructionComment, fixed_byte_count, pattern_atom_ok

# Lock/repeat (F0, F2, F3), segment overrides and operand/address-size overrides (66, 67).
LEGACY_PREFIX_BYTES = frozenset({0xF0, 0xF2, 0xF3, 0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65, 0x66, 0x67})

# Maximum bytes for the inter-instruction gap wildcard token ``[0-K]``.
INTER_INSTRUCTION_GAP = 4

# An instruction with fewer fixed bytes than this once masked, or a relative branch, is generic:
# the suggestion for what to leave out when the user picks the instructions to keep.
DISTINCTIVE_MIN_FIXED_BYTES = 2
# A run of skipped instructions becomes one jump of up to its own length plus this many bytes.
SKIPPED_RUN_SLACK = 4
# yara-x stops matching a hex string somewhere past a thousand masked instructions, and a
# string that long says little anyway, so a longer block is split into strings of this many.
MAX_STRING_INSTRUCTIONS = 64

_PATTERN_TOKEN_RE = re.compile(r"(?P<nibble>[0-9A-Fa-f])|(?P<any>\?)|(?P<group>[(|)])|\[(?P<lo>\d+)-(?P<hi>\d+)\]")


@dataclass(frozen=True)
class PatternResult:
    pattern: str
    annotations: list[YaraInstructionComment]
    # Per instruction: whether it is generic once masked (see DISTINCTIVE_MIN_FIXED_BYTES).
    generic: list[bool] = field(default_factory=list)


def pattern_to_regex(pattern: str) -> str | None:
    """Translate a generated YARA hex pattern into a regex over an uppercase hex dump.

    ``?`` becomes a hex-nibble class, ``(a|b)`` groups pass through, and a ``[m-n]`` jump
    becomes ``[0-9A-F]{2m,2n}`` (two hex digits per skipped byte). Returns ``None`` for any
    other character, which the caller treats as a non-match.
    """
    out = []
    position = 0
    for token in _PATTERN_TOKEN_RE.finditer(pattern):
        if token.start() != position:
            return None
        position = token.end()
        if token["nibble"]:
            out.append(token["nibble"].upper())
        elif token["any"]:
            out.append("[0-9A-F]")
        elif token["group"]:
            out.append(token["group"])
        else:
            out.append(f"[0-9A-F]{{{2 * int(token['lo'])},{2 * int(token['hi'])}}}")
    return "".join(out) if position == len(pattern) else None


def _finalize_instr_template(instr_template: str, instr_data: bytes) -> tuple[str, bool]:
    """Guarantee a per-instruction template matches the instruction it was built from.

    Disassembler metadata can be inconsistent on degenerate byte sequences, and encodings
    outside the legacy ModR/M scheme (VEX/EVEX) are not modelled. Either can yield a template
    that does not match its own instruction, so fall back to the literal bytes then.
    Returns the template and whether the fallback was used.
    """
    target = instr_data.hex().upper()
    regex = pattern_to_regex(instr_template)
    if regex is not None and re.fullmatch(regex, target):
        return instr_template, False

    return target, True


def _enforce_block_atom(parts: list[tuple[str, bytes, str]], min_atom: int = 2) -> list[str]:
    """Ensure a multi-instruction block keeps a fixed-byte run YARA can use as an atom.

    Heavy parameterization can leave no run of ``min_atom`` fixed bytes, which YARA cannot
    prefilter on. Each part is ``(template, bytes, anchor)``, where the anchor holds registers
    and encoding variants fixed but still masks addresses, offsets and immediates. Swap
    instructions to their anchor until an atom exists, preferring one without a deliberate
    alternation, then the longest; only if that is not enough, to their literal bytes.
    Single-instruction patterns are left alone: the user selected exactly that instruction.
    """
    templates = [template for template, _, _ in parts]
    if len(parts) <= 1 or pattern_atom_ok("".join(templates), min_atom):
        return templates

    order = sorted(range(len(parts)), key=lambda i: ("(" not in parts[i][0], len(parts[i][1])), reverse=True)
    for literal in (False, True):
        for index in order:
            _, data, anchor = parts[index]
            replacement = data.hex().upper() if literal else anchor
            if len(data) < min_atom or replacement == templates[index]:
                continue
            templates[index] = replacement
            if pattern_atom_ok("".join(templates), min_atom):
                return templates
    return templates


def anchor_settings(settings: SettingsDialog) -> SettingsDialog:
    """A copy of ``settings`` that holds every register and emits no encoding variants."""
    anchor = copy(settings)
    for name in (
        "cGpRegistersParam",
        "cSRegistersParam",
        "cBranchEncodingVariants",
        "cStackDispSizeVariants",
        "cAtomGovernor",
    ):
        setattr(anchor, name, type(getattr(settings, name))())
    return anchor


def split_code(md: Cs, code: bytes, addr: int, limit: int = MAX_STRING_INSTRUCTIONS) -> list[tuple[int, bytes]]:
    """``code`` as ``(address, bytes)`` pieces of at most ``limit`` instructions each."""
    starts = [address - addr for address, *_ in md.disasm_lite(code, addr)][::limit]
    return [(addr + start, code[start:end]) for start, end in zip(starts, [*starts[1:], len(code)])] or [(addr, code)]


def loosened_settings(settings: SettingsDialog) -> SettingsDialog:
    """A copy of ``settings`` that wildcards every register, constant, memory offset and address.

    The atom governor is off: it would hold one instruction's registers, which another sample
    may not share.
    """
    loose = copy(settings)
    loose.cAtomGovernor = type(settings.cAtomGovernor)()
    for name in (
        "cGpRegistersParam",
        "cSRegistersParam",
        "cImmediateParam",
        "cGpDisplacementParam",
        "cSDisplacementParam",
    ):
        control = type(getattr(settings, name))()
        control.checked = True
        setattr(loose, name, control)
    every_register = type(settings)()
    every_register.check_all_gp(True)
    every_register.check_all_sp(True)
    loose.gp_regs = every_register.gp_regs
    loose.sp_regs = every_register.sp_regs
    loose.address_parameterization_mode = loose.offset_parameterization_mode = 0
    return loose


def _offset_body(instr, settings: SettingsDialog) -> str:
    imm = instr.bytes[instr.imm_offset : instr.imm_offset + instr.imm_size]
    return mask_keeping_tail(imm, settings.offset_parameterization_mode)


def _with_branch_variant(native: str, alternate: str, settings: SettingsDialog, has_legacy_prefix: bool) -> str:
    """Pair a branch encoding with its short<->near counterpart as a YARA alternation.

    Compilers pick rel8 or rel16/32 purely by target distance. Skipped under a legacy prefix:
    it is emitted outside this template and an operand-size prefix changes the counterpart's
    length.
    """
    if not settings.cBranchEncodingVariants.checked or has_legacy_prefix:
        return native
    return f"({native}|{alternate})"


def _is_relative_branch(instr) -> bool:
    dw_opcode = unpack("<I", bytes(instr.opcode))[0]
    return dw_opcode in (0xE8, 0xE9, 0xEB) or 0x70 <= dw_opcode <= 0x7F or 0x800F <= dw_opcode <= 0x8F0F


def _opcode_embeds_register(dw_opcode: int) -> bool:
    """Whether the opcode carries a register in its low 3 bits: INC/DEC, PUSH/POP, XCHG and MOV +r."""
    return 0x40 <= dw_opcode < 0x60 or 0x91 <= dw_opcode < 0x98 or 0xB0 <= dw_opcode < 0xC0


def _register_opcode_template(instr, dw_opcode: int, settings: SettingsDialog) -> tuple[str, bool]:
    """Opcode byte of a +r instruction and whether its register bits were wildcarded.

    Only the low 3 bits vary: bit 3 selects the operation (PUSH vs POP, INC vs DEC, MOV imm8
    vs imm32), so a full low-nibble wildcard would match a different instruction.
    """
    regs = [operand.reg for operand in instr.operands if operand.type == X86_OP_REG]
    if regs and all(is_wildcarded(reg, settings) for reg in regs):
        return generate_8bit_pattern_2_0_any(dw_opcode >> 6, (dw_opcode >> 3) & 7, settings), True
    return f"{dw_opcode:02X}", False


def _rex_template(rex: int, free_bits: int, settings: SettingsDialog) -> str:
    """Build the REX-byte template, leaving variable only what the rest of the instruction varies.

    ``free_bits`` is the REX low-nibble mask (``R``=4, ``X``=2, ``B``=1) of extension bits whose
    register field is wildcarded. With none, the byte is literal: freeing an extension bit next
    to a fixed register field would only admit a different register. REX.W follows the
    registers unless ``cRexOperandSizeFixed`` pins it, which stops the pattern matching the
    32-bit-operand cousin of a 64-bit-operand instruction. YARA alternatives are whole bytes,
    so a partial nibble is enumerated.
    """
    if not free_bits:
        return f"{rex:02X}"
    if not settings.cRexOperandSizeFixed.checked:
        free_bits |= 8
    if free_bits == 0xF:
        return f"4{TEMPLATE_SYMBOL}"
    fixed = ~free_bits & 0xF
    return "(" + "|".join(f"{value:02X}" for value in range(0x40, 0x50) if (value ^ rex) & fixed == 0) + ")"


def branch_template(instr, dw_opcode: int, settings: SettingsDialog, has_legacy_prefix: bool) -> str | None:
    """Template (without prefixes) for a relative CALL/JMP/Jcc, else ``None``."""
    # CALL rel16/32 has no short form
    if dw_opcode == 0xE8:
        return "E8" + _offset_body(instr, settings)

    # Jcc rel16/32 (0F 80+cc) <-> Jcc rel8 (70+cc)
    if 0x800F <= dw_opcode <= 0x8F0F:
        native = f"0F{instr.opcode[1]:02X}" + _offset_body(instr, settings)
        short = f"{instr.opcode[1] - 0x10:02X}" + WILDCARD_BYTE
        return _with_branch_variant(native, short, settings, has_legacy_prefix)

    if 0x70 <= dw_opcode <= 0x7F:
        native = f"{dw_opcode:02X}" + WILDCARD_BYTE
        near = f"0F{dw_opcode + 0x10:02X}" + WILDCARD_BYTE * 4
        return _with_branch_variant(native, near, settings, has_legacy_prefix)

    # JMP rel8 (EB) <-> JMP rel16/32 (E9)
    if dw_opcode == 0xEB:
        return _with_branch_variant("EB" + WILDCARD_BYTE, "E9" + WILDCARD_BYTE * 4, settings, has_legacy_prefix)

    if dw_opcode == 0xE9:
        native = "E9" + _offset_body(instr, settings)
        return _with_branch_variant(native, "EB" + WILDCARD_BYTE, settings, has_legacy_prefix)

    return None


def _instr_template(instr, settings: SettingsDialog, db, exact_length=False) -> str:
    data = instr.bytes

    # Count legacy prefixes from the bytes: capstone drops redundant ones (an F3 on
    # `xchg ebx, eax`) from both instr.prefix and instr.opcode.
    prefix_len = 0
    while prefix_len < len(data) and data[prefix_len] in LEGACY_PREFIX_BYTES:
        prefix_len += 1

    dw_opcode = unpack("<I", bytes(instr.opcode))[0]
    op_param = OperandParameterizer(instr, db=db, exact_length=exact_length)
    rex_free_bits = 0
    body = branch_template(instr, dw_opcode, settings, prefix_len > 0)
    if body is None and _opcode_embeds_register(dw_opcode):
        body, wildcarded = _register_opcode_template(instr, dw_opcode, settings)
        body += op_param.parameterize_imm(settings) if instr.imm_offset else ""
        rex_free_bits = int(wildcarded)
    elif body is None:
        # Slice the opcode by field offsets: filtering instr.opcode for non-zero bytes would
        # drop a legitimate 0x00 opcode byte and truncate the 0F 38 / 0F 3A maps.
        opcode_start = prefix_len + (1 if instr.rex else 0)
        field_offsets = [offset for offset in (instr.modrm_offset, instr.disp_offset, instr.imm_offset) if offset]
        opcode = data[opcode_start : min(field_offsets, default=len(data))].hex().upper()

        sib_template = op_param.parameterize_sib_byte(settings) if op_param.sib is not None else ""
        mem_tail = (
            (op_param.parameterize_modrm_byte(settings) if instr.modrm_offset else "")
            + sib_template
            + (op_param.parameterize_disp(settings) if instr.disp_offset else "")
        )
        if settings.cStackDispSizeVariants.checked:
            alternate_tail = op_param.stack_disp_size_variant(sib_template, settings)
            if alternate_tail is not None:
                mem_tail = f"({mem_tail}|{alternate_tail})"

        body = opcode + mem_tail + (op_param.parameterize_imm(settings) if instr.imm_offset else "")
        rex_free_bits = op_param.rex_free_bits(settings)

    rex_template = ""
    if get_bitness() == 64 and instr.rex:
        rex_template = _rex_template(instr.rex, rex_free_bits, settings)

    return data[:prefix_len].hex().upper() + rex_template + body


def create_pattern_from_code(
    md: Cs, code: bytes, addr: int, settings: SettingsDialog, db=None, skip: Sequence[bool] | None = None
) -> PatternResult:
    """Build a parameterized YARA hex pattern, with per-instruction comments, from a byte sequence.

    ``skip`` flags instructions to leave out; each run of them becomes one bounded jump between
    the kept instructions on either side. It is ignored unless at least one instruction is kept.
    """
    governed = settings.cAtomGovernor.checked
    anchored = anchor_settings(settings) if governed else settings
    parts: list[tuple[str, bytes, str]] = []
    branches: list[bool] = []
    annotations = []
    fallback_count = 0
    instrs = list(md.disasm(code, addr))
    for instr in instrs:
        data = instr.bytes
        annotations.append(
            YaraInstructionComment(instr.address, data.hex(), f"{instr.mnemonic} {instr.op_str}".strip())
        )
        template, fell_back = _finalize_instr_template(_instr_template(instr, settings, db), data)
        anchor = _finalize_instr_template(_instr_template(instr, anchored, db), data)[0] if governed else template
        parts.append((template, data, anchor))
        branches.append(_is_relative_branch(instr))
        fallback_count += fell_back

    if fallback_count:
        print(
            f"[!] {fallback_count} instruction(s) could not be parameterized "
            "(degenerate or unsupported encoding); emitted their literal bytes"
        )

    templates = _enforce_block_atom(parts) if governed else [template for template, _, _ in parts]

    generic = [
        is_branch or fixed_byte_count(template) < DISTINCTIVE_MIN_FIXED_BYTES
        for template, is_branch in zip(templates, branches)
    ]
    skipped = list(skip) if skip is not None and len(skip) == len(templates) and not all(skip) else []
    skipped = skipped or [False] * len(templates)

    # Nothing follows the last kept instruction to pin its length, so its register bytes must
    # not admit an encoding that makes it longer. An anchored one holds its registers already.
    last = max((index for index, is_skipped in enumerate(skipped) if not is_skipped), default=None)
    if last is not None and templates[last] == parts[last][0]:
        exact = _instr_template(instrs[last], settings, db, exact_length=True)
        templates[last] = _finalize_instr_template(exact, parts[last][1])[0]

    # yara-x rejects a jump at either end of a pattern, so jumps go between kept instructions only.
    gap = INTER_INSTRUCTION_GAP if settings.cInterInstructionGaps.checked else 0
    pieces = []
    skipped_bytes = 0
    for template, (_, data, _), is_skipped in zip(templates, parts, skipped):
        if is_skipped:
            skipped_bytes += len(data)
            pieces.append("")
            continue
        jump = skipped_bytes + SKIPPED_RUN_SLACK if skipped_bytes else gap
        pieces.append((f"[0-{jump}]" if jump and any(pieces) else "") + template)
        skipped_bytes = 0

    annotations = [replace(annotation, template=piece) for annotation, piece in zip(annotations, pieces)]
    return PatternResult(pattern="".join(pieces), annotations=annotations, generic=generic)
