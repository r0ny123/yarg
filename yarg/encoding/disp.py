from dataclasses import dataclass

from ..utils import mask_keeping_tail


@dataclass
class Displacement:
    disp: int
    data: bytes

    @classmethod
    def from_instr(cls, instr) -> "Displacement":
        # Slicing clamps a bogus instr.disp_size to the bytes actually present.
        return cls(disp=instr.disp, data=instr.bytes[instr.disp_offset : instr.disp_offset + instr.disp_size])

    def masked(self, keep: int = 0) -> str:
        return mask_keeping_tail(self.data, keep)
