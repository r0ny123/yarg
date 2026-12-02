from dataclasses import replace

from capstone.x86_const import X86_OP_REG, X86_REG_FS, X86_REG_GS

from .encoding import Displacement, ModRm, Sib
from .ida_domain_bridge import has_xrefs_to
from .locator import OPERAND_DISP, OPERAND_IMM, OPERAND_MODRM_REG, OPERAND_MODRM_RM, OPERAND_SIB, OperandLocator
from .utils import WILDCARD_BYTE, SettingsDialog, get_bitness, is_gp_reg, is_stack_reg, mask_keeping_tail


def is_wildcarded(reg, settings: SettingsDialog) -> bool:
    if is_stack_reg(reg):
        return settings.cSRegistersParam.checked and reg in settings.sp_regs
    return is_gp_reg(reg) and settings.cGpRegistersParam.checked and reg in settings.gp_regs


def _base_disp_wildcarded(base, settings: SettingsDialog) -> bool:
    if is_stack_reg(base):
        return settings.cSDisplacementParam.checked
    return is_gp_reg(base) and settings.cGpDisplacementParam.checked


class OperandParameterizer:
    def __init__(self, instr, db=None, exact_length=False):
        self._instr = instr
        self._db = db
        self._exact_length = exact_length

        rex = instr.rex & 0xF
        rex_r, rex_x, rex_b = (rex >> 2) & 1, (rex >> 1) & 1, rex & 1

        self.modrm: ModRm | None = None
        self.sib: Sib | None = None
        self.disp: Displacement | None = None

        if instr.modrm_offset:
            self.modrm = ModRm.from_instr(instr, rex_r, rex_b)

        if self.modrm and self.modrm.is_mem_with_sib():
            self.sib = Sib.from_instr(instr, self.modrm.mod, rex_x, rex_b)

        if instr.disp_offset:
            self.disp = Displacement.from_instr(instr)

        self.locator = OperandLocator(instr, self.modrm, self.sib, self.disp)

    def _modrm_rotation(self, settings: SettingsDialog) -> tuple[int, int]:
        """Whether the ModR/M reg and rm register fields are wildcarded, as ``(reg, rm)`` flags."""
        assert self.modrm is not None
        reg_op = self.locator.locate(OPERAND_MODRM_REG)
        rm_op = self.locator.locate(OPERAND_MODRM_RM)

        rotate_rm = False
        if rm_op and rm_op.type == X86_OP_REG:
            rotate_rm = is_wildcarded(rm_op.reg, settings)
        elif rm_op and self.modrm.is_mem_with_rm_base_reg():
            rotate_rm = is_wildcarded(rm_op.mem.base, settings)

        return int(bool(reg_op) and is_wildcarded(reg_op.reg, settings)), int(rotate_rm)

    def parameterize_modrm_byte(self, settings: SettingsDialog) -> str:
        assert self.modrm is not None
        return self.modrm.parameterize(*self._modrm_rotation(settings), settings, self._exact_length)

    def _sib_rotation(self, sib_op, settings: SettingsDialog) -> tuple[int, int]:
        """Whether the SIB index and base register fields are wildcarded, as ``(index, base)`` flags."""
        assert self.sib is not None
        rotate_index = self.sib.is_mem_with_index() and is_wildcarded(sib_op.mem.index, settings)
        rotate_base = self.sib.is_mem_with_base_reg() and is_wildcarded(sib_op.mem.base, settings)
        return int(rotate_index), int(rotate_base)

    def parameterize_sib_byte(self, settings: SettingsDialog) -> str:
        assert self.sib is not None
        sib_op = self.locator.locate(OPERAND_SIB)

        if sib_op is None:
            print(f"[!] {self._instr.address:08X}: Match operands to Sib data failed! Used default template")
            return WILDCARD_BYTE

        return self.sib.parameterize(*self._sib_rotation(sib_op, settings), settings, self._exact_length)

    def rex_free_bits(self, settings: SettingsDialog) -> int:
        """REX.R/X/B bits (as a REX low-nibble mask) whose ModR/M or SIB register field is wildcarded."""
        bits = 0
        if self.modrm is not None:
            rotate_reg, rotate_rm = self._modrm_rotation(settings)
            bits |= rotate_reg << 2 | rotate_rm
        if self.sib is not None:
            sib_op = self.locator.locate(OPERAND_SIB)
            # An unlocated SIB operand is emitted as a full-byte wildcard.
            rotate_index, rotate_base = self._sib_rotation(sib_op, settings) if sib_op else (1, 1)
            bits |= rotate_index << 1 | rotate_base
        return bits

    def _absolute_disp(self, operand, settings: SettingsDialog) -> str:
        assert self.disp is not None
        # An FS/GS-relative displacement is a fixed TEB or TLS offset, not an address that moves.
        if operand is not None and operand.mem.segment in (X86_REG_FS, X86_REG_GS):
            return self.disp.data.hex().upper()
        return self.disp.masked(settings.address_parameterization_mode)

    def parameterize_disp(self, settings: SettingsDialog) -> str:
        assert self.disp is not None
        modrm = self.modrm
        rm_op = self.locator.locate(OPERAND_MODRM_RM)
        sib_op = self.locator.locate(OPERAND_SIB)
        disp_op = self.locator.locate(OPERAND_DISP)

        if rm_op and modrm and modrm.is_mem_with_rm_base_reg_and_disp():
            if _base_disp_wildcarded(rm_op.mem.base, settings):
                return self.disp.masked()

        if sib_op and modrm and modrm.is_mem_with_sib_and_disp():
            if _base_disp_wildcarded(sib_op.mem.base, settings):
                return self.disp.masked()

        if disp_op and not modrm and not self.sib:
            return self._absolute_disp(disp_op, settings)

        if modrm and modrm.is_mem_rip_rel():
            # mod=00 rm=101 is an absolute disp32 in 32-bit code and RIP-relative in 64-bit code.
            if get_bitness() == 32:
                return self._absolute_disp(disp_op, settings)
            return self.disp.masked(settings.offset_parameterization_mode)

        if sib_op and self.sib and self.sib.is_mem_without_base_reg():
            return self._absolute_disp(sib_op, settings)

        return self.disp.data.hex().upper()

    def stack_disp_size_variant(self, sib_t: str, settings: SettingsDialog) -> str | None:
        """Alternate disp8<->disp32 ``modrm+sib+disp`` tail for a wildcarded stack-frame displacement.

        A frame that grows or shrinks across builds moves a slot between the disp8 (mod=01) and
        disp32 (mod=10) encodings. That changes the ModR/M mod bits and the length, so it needs a
        whole-tail alternation. Returns ``None`` unless the base is a stack register and its
        displacement is wildcarded: a literal displacement has exactly one canonical size.
        """
        if self.modrm is None or self.disp is None or self.modrm.mod not in (1, 2):
            return None
        if not settings.cSDisplacementParam.checked:
            return None

        rm_op = self.locator.locate(OPERAND_MODRM_RM)
        sib_op = self.locator.locate(OPERAND_SIB)

        is_stack_rm_base = (
            rm_op is not None and self.modrm.is_mem_with_rm_base_reg_and_disp() and is_stack_reg(rm_op.mem.base)
        )
        is_stack_sib_base = (
            sib_op is not None
            and self.modrm.is_mem_with_sib_and_disp()
            and self.sib is not None
            and self.sib.is_mem_with_base_reg()
            and is_stack_reg(sib_op.mem.base)
        )
        if not (is_stack_rm_base or is_stack_sib_base):
            return None

        alt_modrm = replace(self.modrm, mod=3 - self.modrm.mod)
        alt_disp_size = 4 if alt_modrm.mod == 2 else 1
        alt_modrm_t = alt_modrm.parameterize(*self._modrm_rotation(settings), settings, self._exact_length)
        return alt_modrm_t + sib_t + WILDCARD_BYTE * alt_disp_size

    def parameterize_imm(self, settings: SettingsDialog) -> str:
        # Slicing clamps a bogus instr.imm_size (capstone over-reports it for far ptr16:32 calls).
        imm_offset = self._instr.imm_offset
        imm_data = self._instr.bytes[imm_offset : imm_offset + self._instr.imm_size]
        wildcard = mask_keeping_tail(imm_data)

        imm_op = self.locator.locate(OPERAND_IMM)
        if not imm_op:
            print(f"[!] {self._instr.address:08X}: Unsupported immediate usage")
            return wildcard

        if settings.cImmediateParam.checked:
            return wildcard

        rm_op = self.locator.locate(OPERAND_MODRM_RM)
        reg_op = self.locator.locate(OPERAND_MODRM_REG)
        regs = [op.reg for op in (rm_op, reg_op) if op and op.type == X86_OP_REG]
        if self.modrm is None:
            # The register is in the opcode (mov reg, imm) or implied by it (add eax, imm).
            regs = [op.reg for op in self._instr.operands if op.type == X86_OP_REG]
        if any(
            (is_stack_reg(reg) and settings.cSImmParam.checked) or (is_gp_reg(reg) and settings.cGpImmParam.checked)
            for reg in regs
        ):
            return wildcard

        if has_xrefs_to(self._db, imm_op.imm):
            return mask_keeping_tail(imm_data, settings.address_parameterization_mode)

        return imm_data.hex().upper()
