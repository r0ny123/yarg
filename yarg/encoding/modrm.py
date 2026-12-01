from dataclasses import dataclass

from ..utils import (
    SettingsDialog,
    generate_8bit_pattern_2_0_any,
    generate_8bit_pattern_5_0_any,
    generate_8bit_pattern_5_3_any,
)


@dataclass
class ModRm:
    mod: int
    reg: int
    rm: int
    reg_ext: int
    rm_ext: int

    @classmethod
    def from_instr(cls, instr, reg_ext, rm_ext) -> "ModRm":
        return cls(
            mod=instr.modrm >> 6, reg=(instr.modrm & 0x38) >> 3, rm=instr.modrm & 7, reg_ext=reg_ext, rm_ext=rm_ext
        )

    @property
    def reg_id(self):
        return (self.reg_ext << 3) | self.reg

    @property
    def rm_id(self):
        return (self.rm_ext << 3) | self.rm

    @property
    def value(self):
        return (self.mod << 6) | (self.reg << 3) | self.rm

    def is_only_reg(self):
        return self.mod == 3

    def is_mem_rip_rel(self):
        return self.mod == 0 and self.rm_id in (5, 13)

    def is_mem_with_sib(self):
        return self.rm_id in (4, 12) and self.mod != 3

    def is_mem_with_sib_and_disp(self):
        return self.mod in (1, 2) and self.is_mem_with_sib()

    def is_mem_with_rm_base_reg(self):
        return self.rm_id not in (4, 12) and self.mod != 3

    def is_mem_with_rm_base_reg_and_disp(self):
        return self.mod in (1, 2) and self.is_mem_with_rm_base_reg()

    def parameterize(self, rotate_reg, rotate_rm, settings: SettingsDialog) -> str:
        """Render the byte with mod fixed and the reg and/or rm field wildcarded."""
        if rotate_reg and rotate_rm:
            # Leaving out the escapes below would take 48 or 56 literal alternatives per byte.
            return generate_8bit_pattern_5_0_any(self.mod)
        if rotate_reg:
            return generate_8bit_pattern_5_3_any(self.mod, self.rm, settings)
        if rotate_rm:
            # In a memory form rm=100 means "SIB byte follows" and mod=00 rm=101 "disp32 only":
            # neither is another base register, and both change the instruction's length.
            escapes = () if self.mod == 3 else (4, 5) if self.mod == 0 else (4,)
            return generate_8bit_pattern_2_0_any(self.mod, self.reg, settings, escapes)
        return f"{self.value:02X}"
