import re
from struct import unpack
from binascii import hexlify
from dataclasses import dataclass

from capstone import *

from .operand import OperandParameterizer
from .utils import SettingsDialog, get_bitness, dbg_print, TEMPLATE_SYMBOL
from .yara_output import YaraInstructionComment, pattern_atom_ok


# x86 legacy prefix bytes: lock/repeat (F0, F2, F3), segment overrides
# (2E, 36, 3E, 26, 64, 65), and operand/address-size overrides (66, 67).
LEGACY_PREFIX_BYTES = frozenset({0xF0, 0xF2, 0xF3, 0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65, 0x66, 0x67})

# Maximum bytes for the inter-instruction gap wildcard token ``[0-K]``.
INTER_INSTRUCTION_GAP = 4


@dataclass(frozen=True)
class PatternResult:
    pattern: str
    annotations: list[YaraInstructionComment]


def pattern_to_regex(pattern: str) -> str | None:
    """Translate a generated YARA hex pattern into a regex over an uppercase hex dump.

    Hex nibbles map to themselves, ``?`` to a single hex-nibble class, ``(a|b|...)``
    alternation groups pass through unchanged, and ``[m-n]`` bounded jump tokens map to
    ``[0-9A-F]{2m,2n}`` (each skipped byte is two hex digits). Returns ``None`` if the
    pattern contains an unexpected character, which the caller treats as a non-match.
    """
    out = []
    i = 0
    n = len(pattern)
    while i < n:
        char = pattern[i]
        if char in "0123456789abcdefABCDEF":
            out.append(char.upper())
            i += 1
        elif char == "?":
            out.append("[0-9A-F]")
            i += 1
        elif char in "(|)":
            out.append(char)
            i += 1
        elif char == "[":
            # Parse a bounded jump token [m-n].
            close = pattern.find("]", i)
            if close == -1:
                return None
            token = pattern[i + 1 : close]
            if "-" not in token:
                return None
            parts = token.split("-", 1)
            try:
                lo = int(parts[0])
                hi = int(parts[1])
            except ValueError:
                return None
            out.append(f"[0-9A-F]{{{2 * lo},{2 * hi}}}")
            i = close + 1
        else:
            return None
    return "".join(out)


def _finalize_instr_template(instr_template: str, instr_data: bytes) -> tuple[str, bool]:
    """Guarantee a per-instruction template matches the instruction it was built from.

    A generated pattern must always match the bytes it describes. Disassembler metadata can
    be internally inconsistent on degenerate/obfuscated byte sequences, and encodings outside
    the supported legacy ModR/M scheme (e.g. VEX/EVEX) are not modelled here; either can yield
    a template that does not match the instruction. When that happens, fall back to the literal
    instruction bytes, which match by definition.

    Returns the finalized template and whether the literal fallback was used (the caller
    aggregates fallbacks into a single message instead of printing once per instruction).
    """
    target = instr_data.hex().upper()
    regex = pattern_to_regex(instr_template)
    if regex is not None and re.fullmatch(regex, target):
        return instr_template, False

    return target, True


def _enforce_block_atom(parts: list[tuple[str, bytes]], min_atom: int = 2) -> list[tuple[str, bytes]]:
    """Ensure a multi-instruction block keeps a fixed-byte run YARA can use as an atom.

    Heavy operand/branch parameterization can leave a block with no run of >=``min_atom``
    fixed bytes, which YARA cannot prefilter on (slow full scan, or rejected as too generic).
    When that happens, relock the single longest instruction to its literal bytes — the
    strongest, most discriminating anchor to make concrete — and stop once an atom exists.
    Relocking to literal is lossless against the *source* bytes (a literal always matches),
    trading that one instruction's generality for a viable atom.

    Single-instruction patterns are left untouched: the user selected exactly that
    instruction, so its atom weakness is deliberate, not a side effect of block assembly.
    """
    if len(parts) <= 1 or pattern_atom_ok("".join(template for template, _ in parts), min_atom):
        return parts

    # Prefer relocking a plain (non-alternation) instruction over one carrying a deliberate
    # short/near or register alternation, then the longest — sacrifice the least generality.
    for index in sorted(range(len(parts)), key=lambda i: ("(" not in parts[i][0], len(parts[i][1])), reverse=True):
        template, data = parts[index]
        if len(data) < min_atom or ("?" not in template and "(" not in template):
            continue
        parts[index] = (data.hex().upper(), data)
        if pattern_atom_ok("".join(template for template, _ in parts), min_atom):
            break
    return parts


def _offset_body(instr, mode: int) -> str:
    """Wildcard a relative-offset immediate, optionally locking its low byte(s).

    mode 0 wildcards every immediate byte; mode 1 locks the last byte; mode 2 locks the last
    two (the low bytes move least when a nearby target shifts).
    """
    pair = f"{TEMPLATE_SYMBOL}{TEMPLATE_SYMBOL}"
    n = instr.imm_size
    if mode == 1 and n >= 1:
        return pair * (n - 1) + f"{instr.bytes[-1]:02X}"
    if mode == 2 and n >= 2:
        return pair * (n - 2) + f"{instr.bytes[-2]:02X}{instr.bytes[-1]:02X}"
    return pair * n


def _near_jcc_from_short(short_opcode: int) -> str:
    """Map a one-byte ``Jcc rel8`` opcode (70+cc) to its two-byte ``Jcc rel32`` form (0F 80+cc)."""
    return f"0F{0x80 + (short_opcode - 0x70):02X}"


def _short_jcc_from_near(near_second_opcode: int) -> str:
    """Map the second byte of ``Jcc rel32`` (0F 80+cc) back to the ``Jcc rel8`` opcode (70+cc)."""
    return f"{0x70 + (near_second_opcode - 0x80):02X}"


def _with_branch_variant(native: str, alternate: str, settings: SettingsDialog, has_legacy_prefix: bool) -> str:
    """Pair an encoding with its short<->near counterpart as a lossless YARA alternation.

    Compilers pick the short (rel8) or near (rel16/32) form of a branch purely by target
    distance, so the same source can appear in either form across builds. Emitting both as
    ``(native|alternate)`` tolerates that without changing what the *original* bytes match
    (the native branch matches them; the counterpart is an additional generalization).

    Only applied when the instruction carries no legacy prefix: the prefix is emitted by the
    caller outside this template, and an operand-size (0x66) prefix changes the counterpart's
    length, so grafting the prefix onto the counterpart would describe a malformed encoding.
    The counterpart's displacement is fully wildcarded (rel32/rel8) with no low-byte locking —
    its real displacement is unknown for this instance.
    """
    if not settings.cBranchEncodingVariants.checked or has_legacy_prefix:
        return native
    return f"({native}|{alternate})"


def _opcode_embeds_register(dw_opcode: int) -> bool:
    """Whether the opcode carries a register in its low 3 bits (PUSH/POP/XCHG/MOV +r), extended by REX.B."""
    return 0x50 <= dw_opcode < 0x60 or 0x91 <= dw_opcode < 0x98 or 0xB0 <= dw_opcode < 0xC0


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


def format_debug_table(headers, row) -> str:
    widths = [max(len(str(header)), len(str(value))) for header, value in zip(headers, row)]
    header_line = " | ".join(str(header).ljust(width) for header, width in zip(headers, widths))
    separator = "-+-".join("-" * width for width in widths)
    row_line = " | ".join(str(value).ljust(width) for value, width in zip(row, widths))
    return f"{header_line}\n{separator}\n{row_line}"


def special_templates(
    instr, dw_opcode, settings: SettingsDialog, db=None, has_legacy_prefix: bool = False
) -> str | None:
    """
    Processing special opcodes
    :param instr:  Capstone instruction CsInsn
    :param dw_opcode: Opcode (dword)
    :param settings: Settings instance
    :param has_legacy_prefix: whether a legacy prefix precedes the opcode (gates branch variants)
    :return: (str) Parameterized pattern of the code
    """
    # PUSH +r (b/w/d)
    # POP  +r (b/w/d)
    if 0x50 <= dw_opcode < 0x60:
        return f"5{TEMPLATE_SYMBOL}"

    # INC +r (b/w/d)
    # DEC  +r (b/w/d)
    if 0x40 <= dw_opcode < 0x50:
        return f"4{TEMPLATE_SYMBOL}"

    # XCHG +r (b/w/d)
    if 0x91 <= dw_opcode < 0x98:
        return f"9{TEMPLATE_SYMBOL}"

    # MOV +r, imm
    if 0xB0 <= dw_opcode < 0xC0:
        return f"B{TEMPLATE_SYMBOL}" + OperandParameterizer(instr, db=db).parameterize_imm(settings)

    # CALL rel16/32 (no short relative form exists, so no branch variant)
    if dw_opcode == 0xE8:
        return "E8" + _offset_body(instr, settings.offset_parameterization_mode)

    # Jcc rel16/32 (0F 8x); pair with the rel8 (7x) short form
    if 0x800F <= dw_opcode <= 0x8F0F:
        opcode = "".join([f"{opcode_byte:02X}" for opcode_byte in instr.opcode if opcode_byte])
        native = opcode + _offset_body(instr, settings.offset_parameterization_mode)
        short = f"{_short_jcc_from_near(instr.opcode[1])}??"
        return _with_branch_variant(native, short, settings, has_legacy_prefix)

    # Jcc rel8 (7x); pair with the rel32 (0F 8x) near form
    if 0x70 <= dw_opcode <= 0x7F:
        native = f"{instr.opcode[0]:02X}??"
        near = f"{_near_jcc_from_short(instr.opcode[0])}????????"
        return _with_branch_variant(native, near, settings, has_legacy_prefix)

    # JMP rel8 (EB); pair with the rel32 (E9) near form
    if dw_opcode == 0xEB:
        return _with_branch_variant("EB??", "E9????????", settings, has_legacy_prefix)

    # JMP rel16/32 (E9); pair with the rel8 (EB) short form
    if dw_opcode == 0xE9:
        native = "E9" + _offset_body(instr, settings.offset_parameterization_mode)
        return _with_branch_variant(native, "EB??", settings, has_legacy_prefix)

    return None


def create_pattern_from_code(md: Cs, code: bytes, addr: int, settings: SettingsDialog, db=None) -> PatternResult:
    """
    Builds pattern from byte sequence
    :param md: Capstone disassembler instance
    :param code: Byte sequence
    :param addr: Start address
    :param settings: Settings instance
    :return: Parameterized pattern and per-instruction comments
    """
    parts: list[tuple[str, bytes]] = []
    annotations = []
    fallback_count = 0
    for instr in md.disasm(code, addr):
        instr_template = ""
        instr_data = instr.bytes
        disassembly = f"{instr.mnemonic} {instr.op_str}".strip()
        annotations.append(YaraInstructionComment(instr.address, instr_data.hex(), disassembly))

        instr_template_verb_hdr = ["legacy prefix", "rex", "opcode", "modrm", "sib", "disp", "imm"]
        instr_template_verb = [[]]

        # template legacy prefix.
        # Count the leading legacy-prefix bytes by decoding them directly rather than
        # trusting instr.prefix: capstone silently absorbs redundant/ignored prefixes
        # (e.g. an F3 on `xchg ebx, eax`) into neither instr.prefix nor instr.opcode, so
        # counting instr.prefix would undercount and drop those bytes from the pattern.
        number_of_prefixes = 0
        while number_of_prefixes < len(instr_data) and instr_data[number_of_prefixes] in LEGACY_PREFIX_BYTES:
            number_of_prefixes += 1

        legacy_prefix = "".join([f"{instr_data[x]:02X}" for x in range(number_of_prefixes)])

        instr_template_verb[0].append(legacy_prefix)

        has_rex = get_bitness() == 64 and instr.rex

        dw_opcode = unpack("<I", bytes(instr.opcode))[0]

        opcode_tempalte = special_templates(instr, dw_opcode, settings, db=db, has_legacy_prefix=number_of_prefixes > 0)
        if opcode_tempalte:
            rex_template = ""
            if has_rex:
                rex_template = _rex_template(instr.rex, int(_opcode_embeds_register(dw_opcode)), settings)
            instr_template = legacy_prefix + rex_template + opcode_tempalte
            finalized, fell_back = _finalize_instr_template(instr_template, instr_data)
            parts.append((finalized, instr_data))
            fallback_count += fell_back
            continue

        # No special actions need. Just copy opcodes.
        # Reconstruct the opcode bytes from instruction offsets rather than filtering
        # instr.opcode for truthy bytes: a legitimate opcode byte can be 0x00 (e.g. ADD
        # r/m8, r8 = 0x00, the 0F 00 /r group, three-byte 0F 38/0F 3A maps) and a truthy
        # filter would silently drop it. The opcode spans from just after the legacy
        # prefixes and REX byte up to the first encoded field that follows it.
        opcode_start = number_of_prefixes + (1 if instr.rex else 0)
        opcode_end_candidates = [off for off in (instr.modrm_offset, instr.disp_offset, instr.imm_offset) if off]
        opcode_end = min(opcode_end_candidates) if opcode_end_candidates else len(instr_data)
        opcode_tempalte = instr_data[opcode_start:opcode_end].hex().upper()

        instr_template += opcode_tempalte
        instr_template_verb[0].append(opcode_tempalte)

        op_param = OperandParameterizer(instr, db=db)

        modrm_template = ""
        if instr.modrm_offset:
            modrm_template = op_param.parameterize_modrm_byte(settings)

        instr_template_verb[0].append(modrm_template)

        sib_template = ""
        if op_param.sib is not None:
            sib_template = op_param.parameterize_sib_byte(settings)

        instr_template_verb[0].append(sib_template)

        disp_template = ""
        if instr.disp_offset:
            disp_template = op_param.parameterize_disp(settings)

        instr_template_verb[0].append(disp_template)

        mem_tail = modrm_template + sib_template + disp_template
        if settings.cStackDispSizeVariants.checked:
            alternate_tail = op_param.stack_disp_size_variant(sib_template, settings)
            if alternate_tail is not None:
                mem_tail = f"({mem_tail}|{alternate_tail})"

        instr_template += mem_tail

        imm_template = ""
        if instr.imm_offset:
            dbg_print(
                f"imm: {hexlify(instr_data[instr.imm_offset : instr.imm_offset + instr.imm_size]).decode('utf-8')}"
            )

            imm_template += op_param.parameterize_imm(settings)

        instr_template += imm_template
        instr_template_verb[0].append(imm_template)

        rex_template = _rex_template(instr.rex, op_param.rex_free_bits(settings), settings) if has_rex else ""
        instr_template_verb[0].insert(1, rex_template)
        instr_template = legacy_prefix + rex_template + instr_template

        dbg_print(f"{instr.address:08X}: {instr_template}")
        dbg_print(format_debug_table(instr_template_verb_hdr, instr_template_verb[0]))
        dbg_print("--------------------------------------------------------------")

        finalized, fell_back = _finalize_instr_template(instr_template, instr_data)
        parts.append((finalized, instr_data))
        fallback_count += fell_back

    if fallback_count:
        print(
            f"[!] {fallback_count} instruction(s) could not be parameterized "
            "(degenerate or unsupported encoding); emitted their literal bytes"
        )

    if settings.cAtomGovernor.checked:
        parts = _enforce_block_atom(parts)

    gap_token = f"[0-{INTER_INSTRUCTION_GAP}]"
    if settings.cInterInstructionGaps.checked and len(parts) >= 2:
        # Insert a bounded gap token BETWEEN consecutive instructions only.
        # Never at the start or the end — yara_x forbids leading/trailing jumps.
        templates = [template for template, _ in parts]
        code_pattern = gap_token.join(templates)
        # Sanity: no jump at start or end, no two adjacent jumps.
        assert not code_pattern.startswith("["), "gap token must not be at the start"
        assert not code_pattern.endswith("]"), "gap token must not be at the end"
        assert "]]" not in code_pattern, "adjacent gap tokens are not allowed"
    else:
        code_pattern = "".join(template for template, _ in parts)
    return PatternResult(pattern=code_pattern, annotations=annotations)
