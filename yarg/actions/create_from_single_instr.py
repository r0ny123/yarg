import ida_bytes
import ida_idaapi
import ida_kernwin as kw

from ..utils import VAR_NAME
from ..yara_output import build_code_rule
from .common import (
    ActionAborted,
    PatternActionHandler,
    generate_pattern,
    open_database,
    prepare,
    read_code,
    rule_context,
)


class CreatePatternFromSelectedInstructionHandler(PatternActionHandler):
    def generate(self):
        ea = kw.get_screen_ea()
        if ea == ida_idaapi.BADADDR:
            raise ActionAborted("Selected instruction is invalid")

        code = read_code(ea, ea + ida_bytes.get_item_size(ea), "Selected instruction")
        bitness, md, settings = prepare()
        with open_database() as db:
            pattern, annotations = generate_pattern(md, code, ea, settings, db)
            context = rule_context(db, "Instruction in", ea, ea + len(code), bitness)

        rule = build_code_rule(ea, pattern, annotations, bitness, VAR_NAME, "instr", **context)
        return f"YarG instruction {ea:0{bitness // 4}X}", rule
