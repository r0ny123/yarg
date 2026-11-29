from collections.abc import Iterator
from contextlib import contextmanager

import ida_bytes
import ida_kernwin as kw
from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs

from ..builder import create_pattern_from_code
from ..ida_domain_bridge import current_database
from ..rule_viewer import show_yara_rule
from ..utils import SettingsDialog, __ver_major__, __ver_minor__, get_bitness
from ..yara_output import YaraOutputError


# The settings last accepted in this IDA session, offered again on the next action.
_settings: SettingsDialog | None = None


class ActionAborted(Exception):
    """Stops an action; its message, if any, is shown to the user (none when the user cancelled)."""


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


def generate_pattern(md: Cs, code: bytes, ea: int, settings: SettingsDialog, db) -> tuple[str, list]:
    result = create_pattern_from_code(md, code, ea, settings, db=db)
    pattern = result.pattern
    if settings.cStripWildCards.checked:
        while pattern.endswith("??"):
            pattern = pattern[:-2]
    return pattern, result.annotations
