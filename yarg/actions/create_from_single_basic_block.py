import ida_idaapi
import ida_kernwin as kw

from ..ida_domain_bridge import get_function_at, iter_basic_blocks
from ..utils import VAR_NAME
from ..yara_output import build_code_rule
from .common import (
    chosen_samples,
    ActionAborted,
    PatternActionHandler,
    generate_pattern,
    open_database,
    prepare,
    read_code,
    rule_context,
    verify_samples,
)


class CreatePatternFromSelectedBasicBlockHandler(PatternActionHandler):
    def generate(self):
        ea = kw.get_screen_ea()
        if ea == ida_idaapi.BADADDR:
            raise ActionAborted("Selected instruction is invalid")

        with open_database() as db:
            func = get_function_at(db, ea)
            if not func:
                raise ActionAborted("Selected address does not belong to a function")
            bb = next((block for block in iter_basic_blocks(db, func) if block.start_ea <= ea < block.end_ea), None)
            if bb is None:
                raise ActionAborted("Basic block resolving failed")

            code = read_code(bb.start_ea, bb.end_ea, "Basic block")
            bitness, md, settings = prepare()
            samples = chosen_samples(settings)
            pattern, annotations = generate_pattern(md, code, bb.start_ea, settings, db, pick=True, samples=samples)
            context = rule_context(db, "Basic block in", bb.start_ea, bb.end_ea, bitness, samples)

        rule = build_code_rule(bb.start_ea, pattern, annotations, bitness, VAR_NAME, "bb", **context)
        verify_samples(rule, samples)
        return f"YarG basic block {bb.start_ea:0{bitness // 4}X}", rule
