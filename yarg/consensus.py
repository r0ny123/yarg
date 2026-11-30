"""Loosen a pattern only as far as a set of other samples requires."""

import re
from collections.abc import Sequence

from .yara_output import pattern_matches

_TRAILING_WILDCARDS_RE = re.compile(r"(\?\?|\[\d+-\d+\])+$")


def consensus_templates(strict: Sequence[str], loose: Sequence[str], samples: Sequence[bytes]) -> list[str] | None:
    """Per-instruction templates that match every sample while staying as strict as possible.

    ``strict`` and ``loose`` are the same instructions under the user's settings and with every
    operand wildcarded. Starting from all-loose, each instruction is tightened back if the
    pattern then still matches every sample. ``None`` if even the all-loose pattern does not.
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
    return chosen
