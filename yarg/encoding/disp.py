from dataclasses import dataclass

from ..utils import mask_keeping_tail


@dataclass
class Displacement:
    disp: int
    data: bytes

    @classmethod
    def from_instr(cls, instr) -> "Displacement":
        # The displacement runs up to the immediate, or the end of the instruction. capstone's
        # disp_size is unreliable: it reports 2 for a disp32 under a 66 prefix.
        return cls(disp=instr.disp, data=instr.bytes[instr.disp_offset : instr.imm_offset or len(instr.bytes)])

    def masked(self, keep: int = 0) -> str:
        return mask_keeping_tail(self.data, keep)
