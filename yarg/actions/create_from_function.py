from contextlib import suppress

import ida_kernwin as kw

from ..builder import split_code
from ..ida_domain_bridge import get_function_at, iter_basic_blocks
from ..utils import VAR_NAME
from ..yara_output import STRONG_BLOCK_FIXED_BYTES, build_function_rule, fixed_byte_count, pattern_atom_ok
from .common import (
    NotInAllSamples,
    chosen_samples,
    ActionAborted,
    PatternActionHandler,
    generate_pattern,
    open_database,
    prepare,
    read_code,
    rule_context,
    UndecodableCode,
    verify_samples,
)


class CreatePatternFromFunctionHandler(PatternActionHandler):
    def generate(self):
        ea = kw.get_screen_ea()
        with open_database() as db:
            func = get_function_at(db, ea)
            if not func:
                raise ActionAborted("Selected address does not belong to a function")

            bitness, md, settings = prepare()
            samples = chosen_samples(settings)
            block_patterns = []
            blocks = 0
            for block in iter_basic_blocks(db, func):
                code = read_code(block.start_ea, block.end_ea, "Basic block")
                for start, piece in split_code(md, code, block.start_ea):
                    blocks += 1
                    with suppress(NotInAllSamples):
                        try:
                            pattern, annotations = generate_pattern(md, piece, start, settings, db, samples=samples)
                        except UndecodableCode as exc:
                            print(f"[YarG] Block {start:#x} left out. {exc.args[0]}")
                            continue
                        block_patterns.append((start, pattern, annotations))
            context = rule_context(db, "Function", func.start_ea, func.end_ea, bitness, samples)

        if samples:
            print(f"[YarG] {len(block_patterns)} of {blocks} basic blocks occur in every chosen sample")
            if not block_patterns:
                raise NotInAllSamples()
        if not block_patterns:
            raise ActionAborted("No basic block of this function could be turned into a pattern")

        weak_blocks = [block_ea for block_ea, pattern, _ in block_patterns if not pattern_atom_ok(pattern)]
        if weak_blocks:
            print(
                f"[YarG] {len(weak_blocks)}/{len(block_patterns)} block(s) lack a 2-byte fixed atom "
                f"(weak YARA prefilter): {', '.join(hex(b) for b in weak_blocks)}"
            )

        if not any(fixed_byte_count(pattern) >= STRONG_BLOCK_FIXED_BYTES for _, pattern, _ in block_patterns):
            kw.warning(
                f"[YarG] No basic block of this function has {STRONG_BLOCK_FIXED_BYTES} or more fixed bytes. "
                "The rule is likely to match unrelated files."
            )

        rule = build_function_rule(
            ea,
            block_patterns,
            bitness,
            VAR_NAME,
            weighted_voting=settings.cWeightedBlockVoting.checked,
            require_strong=bool(samples),
            **context,
        )
        verify_samples(rule, samples)
        return f"YarG function {ea:0{bitness // 4}X}", rule
