import importlib
from contextlib import suppress

import ida_idaapi
import ida_kernwin as kw

from yarg.version import __ver_major__, __ver_minor__


MIN_IDA_SDK_VERSION = 930
YARG_CLEANUP_ATTR = "_yarg_for_yara_cleanup"


class YaraBuilder(ida_idaapi.plugin_t):
    flags = ida_idaapi.PLUGIN_FIX | ida_idaapi.PLUGIN_HIDE
    help = f"YarG for Yara v{__ver_major__}.{__ver_minor__}. Create YARA rules/patterns from code"
    wanted_name = "YarG for Yara"
    wanted_hotkey = ""
    comment = ""

    def __init__(self):
        super().__init__()
        self._hooks = None
        self._actions_manager = None
        self._cleanup_handle = None

    def init(self):
        if 0 < getattr(ida_idaapi, "IDA_SDK_VERSION", 0) < MIN_IDA_SDK_VERSION:
            kw.warning("[YarG] IDA Pro 9.3 or newer is required")
            return ida_idaapi.PLUGIN_SKIP

        self._cleanup_previous_instance()

        try:
            importlib.import_module("capstone")
            importlib.import_module("yara_x")
            from yarg.actions import ActionsManager, Hooks
        except Exception as exc:
            kw.warning(f"[YarG] Plugin dependencies are not available: {exc}")
            return ida_idaapi.PLUGIN_SKIP

        actions_manager = ActionsManager()
        if not actions_manager.register_defaults():
            kw.warning("[YarG] Failed to register one or more actions")
            return ida_idaapi.PLUGIN_SKIP

        hooks = Hooks(actions_manager)
        if not hooks.hook():
            kw.warning("[YarG] Failed to install UI hooks")
            actions_manager.unregister_all()
            return ida_idaapi.PLUGIN_SKIP

        self._actions_manager = actions_manager
        self._hooks = hooks
        # A bound method is a new object on every access, so keep the one published for identity checks.
        self._cleanup_handle = self._cleanup
        setattr(kw, YARG_CLEANUP_ATTR, self._cleanup_handle)
        return ida_idaapi.PLUGIN_KEEP

    def term(self):
        self._cleanup()

    def _cleanup_previous_instance(self):
        previous_cleanup = getattr(kw, YARG_CLEANUP_ATTR, None)
        if previous_cleanup is None:
            return
        with suppress(Exception):
            previous_cleanup()
        if getattr(kw, YARG_CLEANUP_ATTR, None) is previous_cleanup:
            delattr(kw, YARG_CLEANUP_ATTR)

    def _cleanup(self):
        if self._hooks is not None:
            self._hooks.unhook()
            self._hooks = None
        if self._actions_manager is not None:
            self._actions_manager.unregister_all()
            self._actions_manager = None
        with suppress(Exception):
            from yarg.rule_viewer import close_all_viewers

            close_all_viewers()
        if self._cleanup_handle is not None and getattr(kw, YARG_CLEANUP_ATTR, None) is self._cleanup_handle:
            delattr(kw, YARG_CLEANUP_ATTR)
        self._cleanup_handle = None

    def run(self, arg):
        pass


def PLUGIN_ENTRY():
    return YaraBuilder()
