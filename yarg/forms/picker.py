from PySide6 import QtCore, QtGui, QtWidgets


def pick_instructions(rows: list[tuple[int, str]], suggested: list[bool]) -> list[bool] | None:
    """Ask which instructions to keep. Returns one flag per row, or ``None`` if cancelled."""
    dialog = QtWidgets.QDialog()
    dialog.setWindowTitle("YarG: instructions to keep")
    dialog.setModal(True)
    dialog.setSizeGripEnabled(True)
    dialog.resize(640, 520)

    layout = QtWidgets.QVBoxLayout(dialog)
    hint = QtWidgets.QLabel(
        "Ticked instructions stay in the rule. Each run of unticked ones becomes a jump, so the code "
        "between the kept instructions may change. Keep the ones that make this code recognisable."
    )
    hint.setWordWrap(True)
    layout.addWidget(hint)

    instructions = QtWidgets.QListWidget()
    instructions.setFont(QtGui.QFontDatabase.systemFont(QtGui.QFontDatabase.SystemFont.FixedFont))
    for ea, disassembly in rows:
        item = QtWidgets.QListWidgetItem(f"{ea:X}  {disassembly}")
        item.setFlags(item.flags() | QtCore.Qt.ItemFlag.ItemIsUserCheckable)
        instructions.addItem(item)
    layout.addWidget(instructions)

    def set_checked(states):
        for index, keep in enumerate(states):
            state = QtCore.Qt.CheckState.Checked if keep else QtCore.Qt.CheckState.Unchecked
            instructions.item(index).setCheckState(state)

    set_checked(suggested)

    standard = QtWidgets.QDialogButtonBox.StandardButton
    buttons = QtWidgets.QDialogButtonBox(standard.Ok | standard.Cancel)
    role = QtWidgets.QDialogButtonBox.ButtonRole.ActionRole
    buttons.addButton("Keep &all", role).clicked.connect(lambda: set_checked([True] * len(rows)))
    buttons.addButton("&Suggested", role).clicked.connect(lambda: set_checked(suggested))
    buttons.accepted.connect(dialog.accept)
    buttons.rejected.connect(dialog.reject)
    layout.addWidget(buttons)

    checked = QtCore.Qt.CheckState.Checked
    ok = buttons.button(standard.Ok)

    def update_ok(*_):
        ok.setEnabled(any(instructions.item(index).checkState() == checked for index in range(len(rows))))

    instructions.itemChanged.connect(update_ok)
    update_ok()

    if dialog.exec() != QtWidgets.QDialog.DialogCode.Accepted:
        return None
    return [instructions.item(index).checkState() == checked for index in range(len(rows))]
