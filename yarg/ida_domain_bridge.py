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


def get_function_at(db, ea):
    return db.functions.get_at(ea)


def iter_basic_blocks(db, func):
    return _flowchart_cls()(db, func)


def has_xrefs_to(db, ea: int) -> bool:
    xrefs = getattr(db, "xrefs", None)
    refs_to = getattr(xrefs, "to_ea", None) or getattr(xrefs, "to", None)
    if refs_to is None:
        return False
    try:
        return any(True for _ in refs_to(ea))
    except Exception:
        return False
