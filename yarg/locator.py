from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

from .encoding import Displacement, ModRm, Sib
from .utils import get_bitness, get_reg, get_reg_size

OPERAND_MODRM_REG = 0
OPERAND_MODRM_RM = 1
OPERAND_SIB = 2
OPERAND_IMM = 3
OPERAND_DISP = 4

# Opcodes whose ModR/M reg field selects the operation instead of naming a register.
_GROUP_OPCODES = frozenset(
    {0x80, 0x81, 0x82, 0x83, 0x8F, 0xC0, 0xC1, 0xC6, 0xC7, 0xD0, 0xD1, 0xD2, 0xD3, 0xF6, 0xF7, 0xFE, 0xFF}
    | set(range(0xD8, 0xE0))
)
_GROUP_OPCODES_0F = frozenset({0x00, 0x01, 0x0D, 0x71, 0x72, 0x73, 0xAE, 0xBA, 0xC7} | set(range(0x18, 0x20)))


def _reg_field_is_opcode_extension(opcode) -> bool:
    return opcode[1] in _GROUP_OPCODES_0F if opcode[0] == 0x0F else opcode[0] in _GROUP_OPCODES


class OperandLocator:
    """Map capstone operands to the encoded field (ModR/M reg or rm, SIB, imm, disp) that carries them."""

    def __init__(self, instr, modrm: ModRm | None, sib: Sib | None, disp: Displacement | None):
        self._instr = instr
        self._mapping = [None] * 5
        self._modrm = modrm
        self._sib = sib
        self._disp = disp

        if len(instr.operands) > len(self._mapping):
            print(f"[!] Instruction at '{instr.address:08X}' have too much operands. Operands Locating failed")
            return

        for operand in instr.operands:
            slot = self._slot_for(operand)
            if slot is not None:
                self._mapping[slot] = operand

    def _slot_for(self, operand) -> int | None:
        instr, modrm, sib = self._instr, self._modrm, self._sib
        is_reg = operand.type == X86_OP_REG
        is_mem = operand.type == X86_OP_MEM

        if operand.type == X86_OP_IMM:
            return OPERAND_IMM

        rm_free = self._mapping[OPERAND_MODRM_RM] is None
        if modrm and modrm.is_only_reg() and rm_free and is_reg:
            if operand.reg == get_reg(modrm.rm_id, get_reg_size(operand.reg), instr):
                return OPERAND_MODRM_RM

        if is_mem and modrm and modrm.is_mem_with_rm_base_reg() and rm_free and get_reg_size(operand.mem.base):
            if operand.mem.base == get_reg(modrm.rm_id, get_reg_size(operand.mem.base), instr):
                return OPERAND_MODRM_RM

        if is_mem and modrm and modrm.is_mem_with_sib() and self._mapping[OPERAND_SIB] is None and sib:
            if sib.is_mem_with_base_reg():
                base_size = get_reg_size(operand.mem.base) or get_bitness()
                if operand.mem.base == get_reg(sib.base_id, base_size, instr):
                    return OPERAND_SIB

            if sib.is_mem_with_only_index_disp_32():
                index_size = get_reg_size(operand.mem.index) or get_bitness()
                if operand.mem.index == get_reg(sib.index_id, index_size, instr):
                    return OPERAND_SIB

            # No base and no index: the 64-bit encoding of an absolute disp32 address.
            if sib.is_mem_without_base_reg() and not sib.is_mem_with_index():
                return OPERAND_SIB

        if not modrm and not sib and self._disp and is_mem and self._disp.disp == operand.mem.disp:
            return OPERAND_DISP

        if is_mem and modrm and modrm.is_mem_rip_rel():
            return OPERAND_DISP

        # In a group opcode an implicit operand can equal the register the reg field would name
        # (CL is register 1 and ROR is /1), which must not get the operation wildcarded.
        reg_free = self._mapping[OPERAND_MODRM_REG] is None and not _reg_field_is_opcode_extension(instr.opcode)
        if modrm and is_reg and get_reg_size(operand.reg) and reg_free:
            if operand.reg == get_reg(modrm.reg_id, get_reg_size(operand.reg), instr):
                return OPERAND_MODRM_REG

        return None

    def locate(self, id: int):
        if id >= len(self._mapping):
            return None

        return self._mapping[id]
