from binascii import hexlify
from dataclasses import replace

from .ida_domain_bridge import has_xrefs_to
from .encoding import ModRm, Sib, Displacement
from .locator import *
from .utils import SettingsDialog, is_gp_reg, is_stack_reg, TEMPLATE_SYMBOL, get_bitness, dbg_print, __debugmode__


class OperandParameterizer:
    def __init__(self, instr, db=None):
        self._instr = instr
        self._db = db

        if __debugmode__:
            c = -1
            for operand in instr.operands:
                c += 1
                if operand.type == X86_OP_REG:
                    dbg_print("\t\toperands[%u].type: REG = %s" % (c, instr.reg_name(operand.reg)))
                if operand.type == X86_OP_IMM:
                    dbg_print("\t\toperands[%u].type: IMM = 0x%s" % (c, hex(operand.imm)))
                if operand.type == X86_OP_MEM:
                    dbg_print("\t\toperands[%u].type: MEM" % c)
                    if operand.mem.segment != 0:
                        dbg_print("\t\t\toperands[%u].mem.segment: REG = %s" % (c, instr.reg_name(operand.mem.segment)))
                    if operand.mem.base != 0:
                        dbg_print("\t\t\toperands[%u].mem.base: REG = %s" % (c, instr.reg_name(operand.mem.base)))
                    if operand.mem.index != 0:
                        dbg_print("\t\t\toperands[%u].mem.index: REG = %s" % (c, instr.reg_name(operand.mem.index)))
                    if operand.mem.scale != 1:
                        dbg_print("\t\t\toperands[%u].mem.scale: %u" % (c, operand.mem.scale))
                    if operand.mem.disp != 0:
                        dbg_print("\t\t\toperands[%u].mem.disp: 0x%s" % (c, hex(operand.mem.disp)))

        R = 0
        B = 0
        X = 0
        if instr.rex:
            prefix = instr.rex & 0xF

            R = (prefix & 4) >> 2
            B = prefix & 1
            X = (prefix & 2) >> 1

        self.modrm: ModRm | None = None
        self.sib: Sib | None = None
        self.disp: Displacement | None = None

        if instr.modrm_offset:
            self.modrm: ModRm = ModRm.from_instr(self._instr, R, B)
            if __debugmode__:
                self.modrm.print()

        if self.modrm and self.modrm.is_mem_with_sib():
            self.sib = Sib.from_instr(self._instr, self.modrm.mod, X, B)
            if __debugmode__:
                self.sib.print()

        if instr.disp_offset:
            self.disp = Displacement.from_instr(instr, self.modrm, self.sib)
            if __debugmode__:
                self.disp.print()

        self.locator = OperandLocator(instr, self.modrm, self.sib, self.disp)

    def _modrm_rotation(self, settings: SettingsDialog) -> tuple[int, int]:
        """Whether the ModR/M reg and rm register fields are wildcarded, as ``(reg, rm)`` flags."""
        assert self.modrm is not None
        i = 0
        reg_op = self.locator.locate(OPERAND_MODRM_REG)

        if reg_op and is_stack_reg(reg_op.reg) and settings.cSRegistersParam.checked and reg_op.reg in settings.sp_regs:
            i = 1

        if reg_op and is_gp_reg(reg_op.reg) and settings.cGpRegistersParam.checked and reg_op.reg in settings.gp_regs:
            i = 1

        j = 0
        rm_op = self.locator.locate(OPERAND_MODRM_RM)

        if rm_op and rm_op.type == X86_OP_REG:
            if is_stack_reg(rm_op.reg) and settings.cSRegistersParam.checked and rm_op.reg in settings.sp_regs:
                j = 1

            if is_gp_reg(rm_op.reg) and settings.cGpRegistersParam.checked and rm_op.reg in settings.gp_regs:
                j = 1

        if rm_op and self.modrm.is_mem_with_rm_base_reg():
            if (
                is_stack_reg(rm_op.mem.base)
                and settings.cSRegistersParam.checked
                and rm_op.mem.base in settings.sp_regs
            ):
                j = 1

            if is_gp_reg(rm_op.mem.base) and settings.cGpRegistersParam.checked and rm_op.mem.base in settings.gp_regs:
                j = 1

        return i, j

    def parameterize_modrm_byte(self, settings: SettingsDialog) -> str:
        """
        Parameterize Mod R/M byte
        :param settings: Settings instance
        :return: (str) Parameterized pattern of the Mod R/M byte
        """
        assert self.modrm is not None
        return self.modrm.parameterize(*self._modrm_rotation(settings), settings)

    def _sib_rotation(self, sib_op, settings: SettingsDialog) -> tuple[int, int]:
        """Whether the SIB index and base register fields are wildcarded, as ``(index, base)`` flags."""
        assert self.sib is not None
        j = 0
        if (
            self.sib.is_mem_with_base_reg()
            and is_stack_reg(sib_op.mem.base)
            and settings.cSRegistersParam.checked
            and sib_op.mem.base in settings.sp_regs
        ):
            j = 1

        if (
            self.sib.is_mem_with_base_reg()
            and is_gp_reg(sib_op.mem.base)
            and settings.cGpRegistersParam.checked
            and sib_op.mem.base in settings.gp_regs
        ):
            j = 1

        i = 0
        if (
            self.sib.is_mem_with_index()
            and is_stack_reg(sib_op.mem.index)
            and settings.cSRegistersParam.checked
            and sib_op.mem.index in settings.sp_regs
        ):
            i = 1

        if (
            self.sib.is_mem_with_index()
            and is_gp_reg(sib_op.mem.index)
            and settings.cGpRegistersParam.checked
            and sib_op.mem.index in settings.gp_regs
        ):
            i = 1

        return i, j

    def parameterize_sib_byte(self, settings: SettingsDialog):
        """
        Parameterize Scale/Index/Base byte
        :param settings: Settings instance
        :return: (str) Parameterized pattern of the SIB byte
        """
        assert self.sib is not None
        sib_op = self.locator.locate(OPERAND_SIB)

        if sib_op is None:
            print(f"[!] {self._instr.address:08X}: Match operands to Sib data failed! Used default template")
            return f"{TEMPLATE_SYMBOL}{TEMPLATE_SYMBOL}"

        return self.sib.parameterize(*self._sib_rotation(sib_op, settings), settings)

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

    def parameterize_disp(self, settings: SettingsDialog):
        """
        Parameterize displacement value
        :param settings: Settings instance
        :return: (str) Parameterized pattern of the displacement value
        """
        assert self.disp is not None

        rm_op = self.locator.locate(OPERAND_MODRM_RM)

        if (
            rm_op
            and self.modrm
            and self.modrm.is_mem_with_rm_base_reg_and_disp()
            and is_gp_reg(rm_op.mem.base)
            and settings.cGpDisplacementParam.checked
        ):
            dbg_print("parameterize_disp(): rm_base_reg_and_disp + gp_reg")
            return self.disp.parameterize_default(settings)

        if (
            rm_op
            and self.modrm
            and self.modrm.is_mem_with_rm_base_reg_and_disp()
            and is_stack_reg(rm_op.mem.base)
            and settings.cSDisplacementParam.checked
        ):
            dbg_print("parameterize_disp(): rm_base_reg_and_disp + sp_reg")
            return self.disp.parameterize_default(settings)

        sib_op = self.locator.locate(OPERAND_SIB)

        if (
            sib_op
            and self.modrm
            and self.modrm.is_mem_with_sib_and_disp()
            and is_gp_reg(sib_op.mem.base)
            and settings.cGpDisplacementParam.checked
        ):
            dbg_print("parameterize_disp(): sib_and_disp + gp_reg")
            return self.disp.parameterize_default(settings)

        if (
            sib_op
            and self.modrm
            and self.modrm.is_mem_with_sib_and_disp()
            and is_stack_reg(sib_op.mem.base)
            and settings.cSDisplacementParam.checked
        ):
            dbg_print("parameterize_disp(): sib_and_disp + sp_reg")
            return self.disp.parameterize_default(settings)

        disp_op = self.locator.locate(OPERAND_DISP)

        if disp_op and not self.modrm and not self.sib:
            dbg_print("parameterize_disp(): only_disp (address)")
            return self.disp.parameterize_address(settings)

        if self.modrm and self.modrm.is_mem_rip_rel():
            if get_bitness() == 32:
                dbg_print("parameterize_disp(): only_disp_rip_rel (address)")
                return self.disp.parameterize_address(settings)
            else:
                dbg_print("parameterize_disp(): only_disp_rip_rel (offset)")
                return self.disp.parameterize_offset(settings)

        if sib_op and self.sib and self.sib.is_mem_without_base_reg():
            dbg_print("parameterize_disp(): sib_without_base (address)")
            return self.disp.parameterize_address(settings)

        # Use the clamped displacement bytes captured by Displacement rather than the raw
        # instr.disp_size, so a bogus size reported by the disassembler cannot leak in here.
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
        alt_modrm_t = alt_modrm.parameterize(*self._modrm_rotation(settings), settings)
        return alt_modrm_t + sib_t + f"{TEMPLATE_SYMBOL}{TEMPLATE_SYMBOL}" * alt_disp_size

    def parameterize_imm(self, settings: SettingsDialog):
        """
        Parameterize immediate value
        :param settings: Settings instance
        :return: (str) Parameterized pattern of the immediate value
        """

        # Clamp imm_size to the bytes actually present: capstone can report a bogus
        # imm_size for some encodings (e.g. far ptr16:32 calls report sizes far larger
        # than the instruction), which would otherwise emit a runaway wildcard sequence.
        imm_offset = self._instr.imm_offset
        imm_data = self._instr.bytes[imm_offset : imm_offset + self._instr.imm_size]
        imm_size = len(imm_data)

        imm_op = self.locator.locate(OPERAND_IMM)

        if not imm_op:
            print(f"[!] {self._instr.address:08X}: Unsupported immediate usage")
            return f"{TEMPLATE_SYMBOL}{TEMPLATE_SYMBOL}" * imm_size

        imm = imm_op.imm

        if settings.cImmediateParam.checked:
            return f"{TEMPLATE_SYMBOL}{TEMPLATE_SYMBOL}" * imm_size

        rm_op = self.locator.locate(OPERAND_MODRM_RM)
        reg_op = self.locator.locate(OPERAND_MODRM_REG)

        if rm_op and rm_op.type == X86_OP_REG and is_stack_reg(rm_op.reg) and settings.cSImmParam.checked:
            return f"{TEMPLATE_SYMBOL}{TEMPLATE_SYMBOL}" * imm_size

        if reg_op and is_stack_reg(reg_op.reg) and settings.cSImmParam.checked:
            return f"{TEMPLATE_SYMBOL}{TEMPLATE_SYMBOL}" * imm_size

        if rm_op and rm_op.type == X86_OP_REG and is_gp_reg(rm_op.reg) and settings.cGpImmParam.checked:
            return f"{TEMPLATE_SYMBOL}{TEMPLATE_SYMBOL}" * imm_size

        if reg_op and is_gp_reg(reg_op.reg) and settings.cGpImmParam.checked:
            return f"{TEMPLATE_SYMBOL}{TEMPLATE_SYMBOL}" * imm_size

        if has_xrefs_to(self._db, imm):
            if settings.address_parameterization_mode == 0:
                return f"{TEMPLATE_SYMBOL}{TEMPLATE_SYMBOL}" * imm_size

            if settings.address_parameterization_mode == 1:
                if imm_size < 1:
                    return ""
                return f"{TEMPLATE_SYMBOL}{TEMPLATE_SYMBOL}" * (imm_size - 1) + f"{imm_data[-1]:02X}"

            if settings.address_parameterization_mode == 2:
                if imm_size < 2:
                    return f"{imm_data[-1]:02X}" if imm_size == 1 else ""
                return (
                    f"{TEMPLATE_SYMBOL}{TEMPLATE_SYMBOL}" * (imm_size - 2)
                    + f"{imm_data[-2]:02X}"
                    + f"{imm_data[-1]:02X}"
                )

        return hexlify(self._instr.bytes[imm_offset : imm_offset + imm_size]).decode("utf-8").upper()
