from yarg import ida_domain_bridge
from yarg.ida_domain_bridge import current_database, has_xrefs_to


class FakeXrefs:
    def __init__(self, values=(), raises=False):
        self.values = values
        self.raises = raises
        self.called_with = None

    def to_ea(self, ea):
        self.called_with = ea
        if self.raises:
            raise ValueError("invalid ea")
        yield from self.values


class LegacyFakeXrefs:
    def __init__(self, values=()):
        self.values = values
        self.called_with = None

    def to(self, ea):
        self.called_with = ea
        yield from self.values


class FakeDb:
    def __init__(self, xrefs):
        self.xrefs = xrefs


class FakeDatabaseHandle:
    def __init__(self):
        self.closed = False
        self.unhooked = False

    def close(self):
        self.closed = True

    def unhook(self):
        self.unhooked = True


class FakeDatabaseFactory:
    def __init__(self, db):
        self.db = db

    def open(self):
        return self.db


def test_has_xrefs_to_uses_ida_domain_to_ea_api():
    xrefs = FakeXrefs(values=[object()])

    assert has_xrefs_to(FakeDb(xrefs), 0x401000) is True
    assert xrefs.called_with == 0x401000


def test_has_xrefs_to_keeps_legacy_to_fallback():
    xrefs = LegacyFakeXrefs(values=[object()])

    assert has_xrefs_to(FakeDb(xrefs), 0x401000) is True
    assert xrefs.called_with == 0x401000


def test_has_xrefs_to_returns_false_for_invalid_or_missing_api():
    assert has_xrefs_to(None, 0x401000) is False
    assert has_xrefs_to(FakeDb(object()), 0x401000) is False
    assert has_xrefs_to(FakeDb(FakeXrefs(raises=True)), 0x401000) is False


def test_current_database_unhooks_in_ida_gui_mode(monkeypatch):
    db = FakeDatabaseHandle()
    monkeypatch.setattr(ida_domain_bridge, "Database", FakeDatabaseFactory(db))
    monkeypatch.setattr(ida_domain_bridge, "_is_ida_library_mode", lambda: False)

    with current_database() as opened:
        assert opened is db

    assert db.closed is False
    assert db.unhooked is True


def test_current_database_closes_in_ida_library_mode(monkeypatch):
    db = FakeDatabaseHandle()
    monkeypatch.setattr(ida_domain_bridge, "Database", FakeDatabaseFactory(db))
    monkeypatch.setattr(ida_domain_bridge, "_is_ida_library_mode", lambda: True)

    with current_database() as opened:
        assert opened is db

    assert db.closed is True
    assert db.unhooked is False


def test_get_function_at():
    class FakeFunctions:
        def __init__(self):
            self.called_ea = None

        def get_at(self, ea):
            self.called_ea = ea
            return "fake_func"

    class FakeDbWithFunctions:
        def __init__(self):
            self.functions = FakeFunctions()

    db = FakeDbWithFunctions()
    assert ida_domain_bridge.get_function_at(db, 0x401000) == "fake_func"
    assert db.functions.called_ea == 0x401000


def test_iter_basic_blocks(monkeypatch):
    class FakeFlowChart:
        def __init__(self, db, func, flags):
            self.db = db
            self.func = func
            assert flags == "noext"

        def __iter__(self):
            yield "block1"
            yield "block2"

    monkeypatch.setattr(ida_domain_bridge, "_flowchart_cls", lambda: FakeFlowChart)
    monkeypatch.setattr(ida_domain_bridge, "_no_external_blocks", lambda: "noext")
    blocks = list(ida_domain_bridge.iter_basic_blocks("fake_db", "fake_func"))
    assert blocks == ["block1", "block2"]


def test_is_ida_library_mode_returns_false_when_missing(monkeypatch):
    import sys

    # Prevent importing these modules by mapping them to None
    monkeypatch.setitem(sys.modules, "ida_kernwin", None)
    monkeypatch.setitem(sys.modules, "ida_domain", None)
    monkeypatch.setitem(sys.modules, "ida_domain.database", None)

    assert ida_domain_bridge._is_ida_library_mode() is False


def test_is_ida_library_mode_calls_is_ida_library(monkeypatch):
    import sys

    class FakeKernwinModule:
        @staticmethod
        def is_ida_library():
            return True

    monkeypatch.setitem(sys.modules, "ida_kernwin", FakeKernwinModule)
    assert ida_domain_bridge._is_ida_library_mode() is True


def test_is_ida_library_mode_handles_exception_gracefully(monkeypatch):
    import sys

    class FakeKernwinModule:
        @staticmethod
        def is_ida_library():
            raise RuntimeError("some SWIG exception")

    monkeypatch.setitem(sys.modules, "ida_kernwin", FakeKernwinModule)
    assert ida_domain_bridge._is_ida_library_mode() is False


def test_file_type_guard_follows_the_format_ida_reports():
    from types import SimpleNamespace

    from yarg.ida_domain_bridge import file_type_guard

    assert file_type_guard(SimpleNamespace(format="Portable executable for AMD64 (PE)")) == "uint16(0) == 0x5A4D"
    assert file_type_guard(SimpleNamespace(format="ELF64 for x86-64 (Shared object)")) == "uint32(0) == 0x464C457F"
    assert "0xFEEDFACF" in file_type_guard(SimpleNamespace(format="Mach-O file (EXECUTE). X86_64"))
    assert file_type_guard(SimpleNamespace(format="Binary file")) == ""


def test_library_code_is_recognised_from_the_function_flags():
    import enum
    from types import SimpleNamespace

    from yarg.ida_domain_bridge import is_library_code

    class Flags(enum.IntFlag):
        NORET = 1
        LIB = 4
        THUNK = 128

    def db_with(flags, func=object()):
        functions = SimpleNamespace(get_at=lambda ea: func, get_flags=lambda f: flags)
        return SimpleNamespace(functions=functions)

    assert is_library_code(db_with(Flags.LIB | Flags.NORET), 0x401000)
    assert is_library_code(db_with(Flags.THUNK), 0x401000)
    assert not is_library_code(db_with(Flags.NORET), 0x401000)
    assert not is_library_code(db_with(Flags.LIB, func=None), 0x401000)
