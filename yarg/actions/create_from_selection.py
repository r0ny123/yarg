from ..utils import VAR_NAME, get_selected_range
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


class CreatePatternFromSelectedCodeHandler(PatternActionHandler):
    def generate(self):
        start, end = get_selected_range()
        if start is None or end is None:
            raise ActionAborted("Selected range is invalid")

        code = read_code(start, end, "Selected range")
        bitness, md, settings = prepare()
        with open_database() as db:
            samples = chosen_samples(settings)
            pattern, annotations = generate_pattern(md, code, start, settings, db, pick=True, samples=samples)
            context = rule_context(db, "Selected code in", start, end, bitness, samples)

        rule = build_code_rule(start, pattern, annotations, bitness, VAR_NAME, "range", rule_end_ea=end, **context)
        verify_samples(rule, samples)
        width = bitness // 4
        return f"YarG range {start:0{width}X}-{end:0{width}X}", rule
