from contextlib import contextmanager

Database = None
FlowChart = None


@contextmanager
def current_database():
    db = _database_cls().open()
    try:
        yield db
    finally:
        if _is_ida_library_mode():
            if (close := getattr(db, "close", None)) is not None:
                close()
        elif (unhook := getattr(db, "unhook", None)) is not None:
            unhook()


def _is_ida_library_mode() -> bool:
    try:
        import ida_kernwin
    except ImportError:
        try:
            from ida_domain.database import ida_kernwin
        except Exception:
            return False
    try:
        return bool(ida_kernwin.is_ida_library())
    except Exception:
        return False


def _database_cls():
    global Database
    if Database is None:
        from ida_domain import Database
    return Database


def _flowchart_cls():
    global FlowChart
    if FlowChart is None:
        from ida_domain.flowchart import FlowChart
    return FlowChart


# Leading magic per file format, as IDA names the format. CAFEBABE is a fat Mach-O.
_FILE_TYPE_GUARDS = (
    ("Portable executable", "uint16(0) == 0x5A4D"),
    ("ELF", "uint32(0) == 0x464C457F"),
    ("Mach-O", "(uint32(0) == 0xFEEDFACF or uint32(0) == 0xFEEDFACE or uint32(0) == 0xBEBAFECA)"),
)


def file_type_guard(db) -> str:
    """YARA check for the magic of the loaded file's format, or ``""`` for raw and unknown formats."""
    file_format = str(db.format)
    return next((guard for name, guard in _FILE_TYPE_GUARDS if name in file_format), "")


def function_name(db, ea) -> str:
    func = get_function_at(db, ea)
    return str(db.functions.get_name(func)) if func else ""


def is_library_code(db, ea) -> bool:
    """Whether ``ea`` lies in a function IDA recognised as library code or as a thunk."""
    func = get_function_at(db, ea)
    if not func:
        return False
    flags = db.functions.get_flags(func)
    return bool(flags & (type(flags).LIB | type(flags).THUNK))


def get_function_at(db, ea):
    return db.functions.get_at(ea)


def _no_external_blocks():
    from ida_domain.flowchart import FlowChartFlags

    return FlowChartFlags.NOEXT


def iter_basic_blocks(db, func):
    # Without NOEXT a tail jump adds an empty block for its target outside the function.
    return _flowchart_cls()(db, func, flags=_no_external_blocks())


def has_xrefs_to(db, ea: int) -> bool:
    xrefs = getattr(db, "xrefs", None)
    refs_to = getattr(xrefs, "to_ea", None) or getattr(xrefs, "to", None)
    if refs_to is None:
        return False
    try:
        return any(True for _ in refs_to(ea))
    except Exception:
        return False
