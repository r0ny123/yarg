"""Loosen a pattern only as far as a set of other samples requires."""

import re
from collections.abc import Sequence

from .yara_output import pattern_atom_ok, pattern_matches

_TRAILING_WILDCARDS_RE = re.compile(r"(\?\?|\[\d+-\d+\])+$")


def consensus_templates(
    strict: Sequence[str], loose: Sequence[str], samples: Sequence[bytes], anchors: Sequence[str] = ()
) -> list[str] | None:
    """Per-instruction templates that match every sample while staying as strict as possible.

    ``strict`` and ``loose`` are the same instructions under the user's settings and with every
    operand wildcarded. Starting from all-loose, each instruction is tightened back if the
    pattern then still matches every sample. ``None`` if even the all-loose pattern does not.
    If the result has no fixed-byte run for YARA to scan with, the longest of ``anchors`` (the
    instructions with their registers held) that every sample still matches replaces its
    instruction.
    """

    def matches_all(templates: Sequence[str]) -> bool:
        pattern = _TRAILING_WILDCARDS_RE.sub("", "".join(templates))
        return bool(pattern) and all(pattern_matches(pattern, sample) for sample in samples)

    if matches_all(strict):
        return list(strict)

    chosen = list(loose)
    if not matches_all(chosen):
        return None

    for index, template in enumerate(strict):
        if template != chosen[index]:
            trial = [*chosen[:index], template, *chosen[index + 1 :]]
            if matches_all(trial):
                chosen = trial

    if anchors and not pattern_atom_ok("".join(chosen)):
        for index in sorted(range(len(chosen)), key=lambda i: len(anchors[i]), reverse=True):
            trial = [*chosen[:index], anchors[index], *chosen[index + 1 :]]
            if pattern_atom_ok("".join(trial)) and matches_all(trial):
                return trial
    return chosen
