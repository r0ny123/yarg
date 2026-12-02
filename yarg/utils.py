import ida_ida
import ida_kernwin as kw
from capstone import x86_const

from .forms import SettingsDialog
from .version import __ver_major__ as __ver_major__, __ver_minor__ as __ver_minor__

VAR_NAME = "code_at_"

TEMPLATE_SYMBOL = "?"
WILDCARD_BYTE = TEMPLATE_SYMBOL * 2


def _regs(low: str, extended_suffix: str) -> list[int]:
    names = low.split() + [f"R{number}{extended_suffix}" for number in range(8, 16)]
    return [getattr(x86_const, f"X86_REG_{name}") for name in names]


# Registers per operand size, indexed by their 4-bit encoding (REX extension bit on top).
REGISTER_LOOKUP_TABLE = {
    8: _regs("AL CL DL BL AH CH DH BH", "B"),
    16: _regs("AX CX DX BX SP BP SI DI", "W"),
    32: _regs("EAX ECX EDX EBX ESP EBP ESI EDI", "D"),
    64: _regs("RAX RCX RDX RBX RSP RBP RSI RDI", ""),
}

# With any REX prefix, encodings 4-7 of an 8-bit register select SPL/BPL/SIL/DIL instead.
_REX_BYTE_REGS = dict(zip(_regs("AH CH DH BH", "B")[:4], _regs("SPL BPL SIL DIL", "B")[:4]))

_STACK_REGS = frozenset(_regs("BP BPL SP SPL ESP EBP RSP RBP", "")[:8])


def mask_keeping_tail(data: bytes, keep: int = 0) -> str:
    """Wildcard ``data`` except its last ``keep`` bytes (the high-order end of a little-endian value)."""
    fixed = data[len(data) - min(keep, len(data)) :]
    return WILDCARD_BYTE * (len(data) - len(fixed)) + fixed.hex().upper()


def _compact_byte_alternatives(values, settings: SettingsDialog) -> str:
    """Render a set of byte alternatives as the most compact *lossless* hex pattern.

    A nibble may be wildcarded only when the alternatives span all 16 of its values;
    otherwise the faithful alternation ``(AA|BB|...)`` is emitted, so a fold can never
    widen the match into the neighbouring, held register field.
    """
    byte_values = sorted(set(values))
    high_nibbles = {value >> 4 for value in byte_values}
    low_nibbles = {value & 0xF for value in byte_values}
    full_nibble = set(range(16))

    if settings.cFoldSameLow4bit.checked and len(high_nibbles) == 1 and low_nibbles == full_nibble:
        return f"{next(iter(high_nibbles)):X}{TEMPLATE_SYMBOL}"

    if settings.cFoldSameHigh4bit.checked and len(low_nibbles) == 1 and high_nibbles == full_nibble:
        return f"{TEMPLATE_SYMBOL}{next(iter(low_nibbles)):X}"

    return "(" + "|".join(f"{value:02X}" for value in byte_values) + ")"


def generate_8bit_pattern_2_0_any(v_7_6, v_5_3, settings: SettingsDialog, exclude=()) -> str:
    fixed = (v_7_6 << 6) | (v_5_3 << 3)
    return _compact_byte_alternatives([fixed | i for i in range(8) if i not in exclude], settings)


def generate_8bit_pattern_5_0_any(v_7_6, settings: SettingsDialog | None = None, exclude=()) -> str:
    """Bits 5-0 free. With ``exclude``, the listed values of bits 2-0 are left out."""
    if not exclude or settings is None:
        return "(" + "|".join(f"{(v_7_6 << 2) | i:X}{TEMPLATE_SYMBOL}" for i in range(4)) + ")"
    values = [(v_7_6 << 6) | (high << 3) | low for high in range(8) for low in range(8) if low not in exclude]
    return _compact_byte_alternatives(values, settings)


def generate_8bit_pattern_5_3_any(v_7_6, v_2_0, settings: SettingsDialog) -> str:
    fixed = (v_7_6 << 6) | v_2_0
    return _compact_byte_alternatives([fixed | (i << 3) for i in range(8)], settings)


def get_reg(reg_id, size, instr) -> int | None:
    try:
        reg = REGISTER_LOOKUP_TABLE.get(size, [])[reg_id]
    except IndexError:
        return None
    return _REX_BYTE_REGS.get(reg, reg) if instr.rex else reg


def get_reg_size(reg) -> int | None:
    if reg in _REX_BYTE_REGS.values():
        return 8
    return next((size for size, regs in REGISTER_LOOKUP_TABLE.items() if reg in regs), None)


def is_stack_reg(reg) -> bool:
    return reg in _STACK_REGS


def is_gp_reg(reg) -> bool:
    return reg != 0 and not is_stack_reg(reg)


def get_bitness() -> int:
    if ida_ida.inf_is_64bit():
        return 64
    if ida_ida.inf_is_32bit_exactly():
        return 32
    return 16


def get_selected_range() -> tuple[int | None, int | None]:
    has_selection, start, end = kw.read_range_selection(kw.get_current_viewer())
    return (start, end) if has_selection else (None, None)
