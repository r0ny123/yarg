import hashlib
import re
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import replace
from datetime import date
from pathlib import Path

import ida_bytes
import ida_ida
import ida_kernwin as kw
from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs
from PySide6 import QtWidgets

from ..builder import MAX_STRING_INSTRUCTIONS, anchor_settings, create_pattern_from_code, loosened_settings
from ..consensus import consensus_templates
from ..forms.picker import pick_instructions
from ..ida_domain_bridge import current_database, file_type_guard, function_name, is_library_code
from ..rule_viewer import show_yara_rule
from ..utils import SettingsDialog, __ver_major__, __ver_minor__, get_bitness
from ..yara_output import YaraOutputError, pattern_matches, rule_matches


# The settings last accepted in this IDA session, offered again on the next action.
_settings: SettingsDialog | None = None
# The other samples last chosen for a multi-sample rule in this IDA session.
_sample_paths: list[str] = []


_TRAILING_WILDCARDS_RE = re.compile(r"(\?\?|\[\d+-\d+\])+$")


class ActionAborted(Exception):
    """Stops an action; its message, if any, is shown to the user (none when the user cancelled)."""


class NotInAllSamples(ActionAborted):
    """The code has no counterpart in at least one of the other samples."""

    def __init__(self):
        super().__init__("This code does not occur in every chosen sample, even with all operands wildcarded.")


class UndecodableCode(ActionAborted):
    """Part of the code is not a decodable instruction, so a rule would cover only what precedes it."""

    def __init__(self, ea: int):
        super().__init__(f"The bytes at {ea:#x} do not decode as an instruction. Select code only.")


class PatternActionHandler(kw.action_handler_t):
    def generate(self) -> tuple[str, str]:
        """Returns ``(viewer title, YARA rule)`` or raises ActionAborted / YaraOutputError."""
        raise NotImplementedError

    def activate(self, ctx):
        try:
            title, rule = self.generate()
        except (ActionAborted, YaraOutputError) as exc:
            if exc.args:
                kw.warning(f"[YarG] {exc}")
            return 0
        show_yara_rule(title, rule)
        return 1

    def update(self, ctx):
        if ctx.widget_type in (kw.BWN_DISASM, kw.BWN_DISASM_ARROWS):
            return kw.AST_ENABLE_FOR_WIDGET
        return kw.AST_DISABLE_FOR_WIDGET


@contextmanager
def open_database() -> Iterator:
    try:
        with current_database() as db:
            yield db
    except ActionAborted:
        raise
    except Exception as exc:
        raise ActionAborted(f"Could not access the IDA database: {exc}") from exc


def read_code(start: int, end: int, what: str) -> bytes:
    code = ida_bytes.get_bytes(start, end - start)
    if not code:
        raise ActionAborted(f"{what} read failed (S:{hex(start)} ; E:{hex(end)})")
    return code


def prepare() -> tuple[int, Cs, SettingsDialog]:
    """Checks the bitness and asks for settings; returns ``(bitness, disassembler, settings)``."""
    if ida_ida.inf_get_procname() != "metapc":
        raise ActionAborted("YarG supports x86 and x86-64 code only")
    bitness = get_bitness()
    if bitness == 16:
        raise ActionAborted("16-bit mode is unsupported")
    md = Cs(CS_ARCH_X86, CS_MODE_32 if bitness == 32 else CS_MODE_64)
    md.detail = True
    global _settings
    settings = _settings
    if settings is None:
        settings = SettingsDialog(version=f"{__ver_major__}.{__ver_minor__}")
        settings.set_default_check_box_values()
    if not settings.Execute():
        raise ActionAborted()
    _settings = settings
    return bitness, md, settings


def chosen_samples(settings: SettingsDialog) -> list[bytes]:
    """The other samples a rule must also match: none unless the option is on, else asked for."""
    if not settings.cMultiSample.checked:
        return []

    global _sample_paths
    paths = _sample_paths
    if paths:
        answer = kw.ask_yn(kw.ASKBTN_YES, "Match the same other samples as last time?\n\n" + "\n".join(paths))
        if answer == kw.ASKBTN_CANCEL:
            raise ActionAborted()
        if answer == kw.ASKBTN_NO:
            paths = []
    if not paths:
        paths, _ = QtWidgets.QFileDialog.getOpenFileNames(None, "Other samples the rule must also match")
        if not paths:
            raise ActionAborted()
    _sample_paths = list(paths)
    return [Path(path).read_bytes() for path in paths]


def rule_context(db, what: str, start: int, end: int, bitness: int, samples: Sequence[bytes] = ()) -> dict:
    """The ``meta`` and ``guard`` arguments of a rule built from ``start``-``end`` of the open database.

    Warns when the code belongs to a library function or thunk, which other programs contain too.
    """
    name = function_name(db, start)
    if is_library_code(db, start):
        kw.warning(
            f"[YarG] {name or 'This code'} is library code or a thunk according to IDA. "
            "A rule on it is likely to match unrelated programs that use the same library."
        )
    meta = {
        "description": " ".join(filter(None, (what, name))),
        "sample_sha256": db.sha256,
        "source": f"{start:#x}-{end:#x}, x86 {bitness}-bit",
        "generator": f"YarG {__ver_major__}.{__ver_minor__}",
        "date": date.today().isoformat(),
    }
    if samples:
        meta["also_matches"] = ", ".join(hashlib.sha256(sample).hexdigest() for sample in samples)
    return {"meta": meta, "guard": file_type_guard(db)}


def verify_samples(rule: str, samples: Sequence[bytes]) -> None:
    """Refuses a finished rule that misses one of the samples its ``meta`` says it matches."""
    missed = [hashlib.sha256(sample).hexdigest() for sample in samples if not rule_matches(rule, sample)]
    if missed:
        raise ActionAborted(
            "The patterns occur in every chosen sample, but the finished rule does not match "
            + ", ".join(missed)
            + ". The usual cause is a file format other than the loaded file's, "
            "which the file-type check in the condition rejects."
        )


def generate_pattern(
    md: Cs, code: bytes, ea: int, settings: SettingsDialog, db, pick=False, samples: Sequence[bytes] = ()
) -> tuple[str, list]:
    """Pattern and annotations for ``code``.

    With ``pick`` the user may choose the instructions to keep. With ``samples`` the pattern is
    loosened just enough to match each of them too, or NotInAllSamples is raised.
    """
    result = create_pattern_from_code(md, code, ea, settings, db=db)
    decoded = sum(len(annotation.raw_bytes) // 2 for annotation in result.annotations)
    if decoded != len(code):
        raise UndecodableCode(ea + decoded)
    skip = None
    if pick and settings.cPickInstructions.checked and len(result.annotations) > 1:
        rows = [(annotation.ea, annotation.disassembly) for annotation in result.annotations]
        keep = pick_instructions(rows, [not generic for generic in result.generic])
        if keep is None:
            raise ActionAborted()
        if not all(keep):
            skip = [not kept for kept in keep]
            result = create_pattern_from_code(md, code, ea, settings, db=db, skip=skip)
            # yara-x can fail to match a long chain of jumps between repeated byte sequences.
            if not pattern_matches(_TRAILING_WILDCARDS_RE.sub("", result.pattern), code):
                raise ActionAborted(
                    "With these instructions left out the rule does not match the selected code. "
                    "Keep more instructions, or at least two with fixed bytes."
                )
    if samples:
        loose = create_pattern_from_code(md, code, ea, loosened_settings(settings), db=db, skip=skip)
        anchors = ()
        if settings.cAtomGovernor.checked:
            anchored = create_pattern_from_code(md, code, ea, anchor_settings(settings), db=db, skip=skip)
            anchors = [annotation.template for annotation in anchored.annotations]
        templates = consensus_templates(
            [annotation.template for annotation in result.annotations],
            [annotation.template for annotation in loose.annotations],
            samples,
            anchors,
        )
        if templates is None:
            raise NotInAllSamples()
        annotations = [
            replace(annotation, template=template) for annotation, template in zip(result.annotations, templates)
        ]
        result = replace(result, pattern="".join(templates), annotations=annotations)
    if len(result.annotations) > MAX_STRING_INSTRUCTIONS and not pattern_matches(
        _TRAILING_WILDCARDS_RE.sub("", result.pattern), code
    ):
        raise ActionAborted(
            f"This code is {len(result.annotations)} instructions long and YARA fails to match a string that long. "
            "Select fewer instructions, or create a function rule, which splits long blocks."
        )
    if not settings.cStripWildCards.checked:
        return result.pattern, result.annotations

    # A trailing jump is stripped too: yara-x rejects a pattern that ends in one.
    pattern = _TRAILING_WILDCARDS_RE.sub("", result.pattern)
    annotations = []
    kept = len(pattern)
    for annotation in result.annotations:
        annotations.append(replace(annotation, template=annotation.template[: max(kept, 0)]))
        kept -= len(annotation.template)
    return pattern, annotations
