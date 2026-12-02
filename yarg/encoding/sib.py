from dataclasses import dataclass

from ..utils import (
    SettingsDialog,
    generate_8bit_pattern_2_0_any,
    generate_8bit_pattern_5_0_any,
    generate_8bit_pattern_5_3_any,
)


@dataclass
class Sib:
    mod: int
    scale: int
    index: int
    base: int
    index_ext: int
    base_ext: int

    @classmethod
    def from_instr(cls, instr, mod, index_ext, base_ext) -> "Sib":
        assert mod != 3

        return cls(
            mod=mod,
            scale=instr.sib >> 6,
            index=(instr.sib & 0x38) >> 3,
            base=instr.sib & 7,
            index_ext=index_ext,
            base_ext=base_ext,
        )

    @property
    def index_id(self):
        return (self.index_ext << 3) | self.index

    @property
    def base_id(self):
        return (self.base_ext << 3) | self.base

    @property
    def value(self):
        return (self.scale << 6) | (self.index << 3) | self.base

    def is_mem_with_base_reg(self):
        return not self.is_mem_without_base_reg()

    def is_mem_without_base_reg(self):
        return self.mod == 0 and self.base_id in (5, 13)

    def is_mem_with_index(self):
        return self.index_id != 4

    def is_mem_with_only_index_disp_32(self):
        return self.is_mem_with_index() and self.is_mem_without_base_reg()

    def parameterize(self, rotate_index, rotate_base, settings: SettingsDialog, exact_length=False) -> str:
        """Render the byte with scale fixed and the index and/or base field wildcarded.

        ``exact_length`` is as for the ModR/M byte.
        """
        # With mod=00, base=101 means "no base, disp32 follows", which changes the length.
        escapes = (5,) if self.mod == 0 else ()
        if rotate_index and rotate_base:
            return generate_8bit_pattern_5_0_any(self.scale, settings, escapes if exact_length else ())
        if rotate_index:
            return generate_8bit_pattern_5_3_any(self.scale, self.base, settings)
        if rotate_base:
            return generate_8bit_pattern_2_0_any(self.scale, self.index, settings, escapes)
        return f"{self.value:02X}"
