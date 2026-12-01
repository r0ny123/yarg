"""The checks around pattern generation that need the action layer but no IDA."""

import importlib
import sys
from unittest.mock import MagicMock

import pytest
from capstone import CS_ARCH_X86, CS_MODE_64, Cs


@pytest.fixture
def common(monkeypatch):
    ida_ida = MagicMock()
    ida_ida.inf_is_64bit.return_value = True
    ida_ida.inf_get_procname.return_value = "metapc"
    for name in ("ida_kernwin", "ida_bytes", "ida_idaapi", "ida_domain"):
        monkeypatch.setitem(sys.modules, name, MagicMock())
    monkeypatch.setitem(sys.modules, "ida_ida", ida_ida)
    for name in [name for name in sys.modules if name.startswith("yarg")]:
        monkeypatch.delitem(sys.modules, name)
    module = importlib.import_module("yarg.actions.common")
    module.ida_ida = ida_ida
    return module


def _settings(common):
    settings = common.SettingsDialog()
    settings.set_default_check_box_values()
    return settings


def _md():
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    return md


def test_code_that_stops_decoding_is_refused_with_the_address(common):
    # mov eax, 5 followed by a lone prefix byte, which is no instruction.
    with pytest.raises(common.UndecodableCode, match="0x401005"):
        common.generate_pattern(_md(), bytes.fromhex("B805000000F0"), 0x401000, _settings(common), None)


def test_a_rule_that_misses_a_listed_sample_is_refused(common):
    rule = "rule r { strings: $a = { B8 05 00 00 00 } condition: uint16(0) == 0x5A4D and $a }"
    common.verify_samples(rule, [b"MZ" + bytes.fromhex("B805000000")])
    with pytest.raises(common.ActionAborted, match="does not match"):
        common.verify_samples(rule, [b"\x7fELF" + bytes.fromhex("B805000000")])


def test_other_processors_are_refused(common):
    common.ida_ida.inf_get_procname.return_value = "ARM"
    with pytest.raises(common.ActionAborted, match="x86"):
        common.prepare()
