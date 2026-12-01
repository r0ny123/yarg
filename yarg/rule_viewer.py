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

        buttons = QtWidgets.QHBoxLayout()
        copy_button = QtWidgets.QPushButton("&Copy rule")
        copy_button.setToolTip("Copy the whole rule to the clipboard")
        copy_button.clicked.connect(lambda: QtWidgets.QApplication.clipboard().setText(self._rule_text))
        save_button = QtWidgets.QPushButton("&Save as...")
        save_button.setToolTip("Save the rule to a .yar file")
        save_button.clicked.connect(self._save)
        buttons.addWidget(copy_button)
        buttons.addWidget(save_button)
        buttons.addStretch(1)
        layout.addLayout(buttons)
        self._parent.setLayout(layout)

    def _save(self):
        path, _ = QtWidgets.QFileDialog.getSaveFileName(self._parent, "Save YARA rule", "", "YARA rules (*.yar)")
        if path:
            with open(path, "w", encoding="utf-8") as rule_file:
                rule_file.write(self._rule_text)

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
