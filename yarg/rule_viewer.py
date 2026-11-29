import itertools
from contextlib import suppress

import ida_kernwin as kw
from PySide6 import QtGui, QtWidgets


_open_viewers = []
_viewer_ids = itertools.count(1)


class YaraRuleViewer(kw.PluginForm):
    def __init__(self, rule_text: str):
        super().__init__()
        self._rule_text = rule_text
        self._parent = None

    def OnCreate(self, form):
        self._parent = self.FormToPyQtWidget(form)
        if self._parent is None:
            return
        layout = QtWidgets.QVBoxLayout()
        layout.setContentsMargins(6, 6, 6, 6)
        editor = QtWidgets.QPlainTextEdit()
        editor.setReadOnly(True)
        editor.setPlainText(self._rule_text)
        editor.setLineWrapMode(QtWidgets.QPlainTextEdit.LineWrapMode.NoWrap)
        editor.setFont(QtGui.QFontDatabase.systemFont(QtGui.QFontDatabase.SystemFont.FixedFont))
        layout.addWidget(editor)
        self._parent.setLayout(layout)

    def OnClose(self, form):
        with suppress(ValueError):
            _open_viewers.remove(self)
        self._parent = None


def close_all_viewers() -> None:
    for viewer in list(_open_viewers):
        # PluginForm.Close has no default for its options argument.
        with suppress(Exception):
            viewer.Close(0)
    _open_viewers.clear()


def show_yara_rule(title: str, rule_text: str) -> None:
    viewer = YaraRuleViewer(rule_text)
    viewer.Show(f"{title} #{next(_viewer_ids)}", kw.PluginForm.WOPN_DP_TAB)
    # Appended only after Show so a Show that raises leaves no stale entry.
    _open_viewers.append(viewer)
