from dataclasses import dataclass

from capstone import x86_const
from PySide6 import QtCore, QtWidgets


def _regs(names: str) -> tuple[int, ...]:
    return tuple(getattr(x86_const, f"X86_REG_{name}") for name in names.split())


_AX = _regs("AH AL AX EAX RAX")
_DX = _regs("DH DL DX EDX RDX")
_CX = _regs("CH CL CX ECX RCX")
_BX = _regs("BH BL BX EBX RBX")
_SI = _regs("SIL SI ESI RSI")
_DI = _regs("DIL DI EDI RDI")
_SP = _regs("SPL SP ESP RSP")
_BP = _regs("BPL BP EBP RBP")
_R8 = _regs("R8B R8W R8D R8")
_R9 = _regs("R9B R9W R9D R9")
_R10 = _regs("R10B R10W R10D R10")
_R11 = _regs("R11B R11W R11D R11")
_R12 = _regs("R12B R12W R12D R12")
_R13 = _regs("R13B R13W R13D R13")
_R14 = _regs("R14B R14W R14D R14")
_R15 = _regs("R15B R15W R15D R15")


@dataclass
class _CheckControl:
    checked: bool = False


def _with_regs(current, regs, include):
    return list(dict.fromkeys([*current, *regs])) if include else [x for x in current if x not in regs]


class SettingsDialog:
    def __init__(self, version="0.1", extension=r"", extension_controls=None):
        self.version = version
        self.extension = extension
        self.extension_controls = extension_controls or {}
        self.address_parameterization_mode = 1
        self.offset_parameterization_mode = 1
        self.is_gp_enabled = True
        self.is_sp_enabled = False
        self.gp_regs = []
        self.sp_regs = []

        self.cGpRegistersParam = _CheckControl()
        self.cSRegistersParam = _CheckControl()
        self.cFoldSameHigh4bit = _CheckControl()
        self.cFoldSameLow4bit = _CheckControl()
        self.cStripWildCards = _CheckControl()
        self.cBranchEncodingVariants = _CheckControl()
        self.cWeightedBlockVoting = _CheckControl()
        self.cAtomGovernor = _CheckControl()
        self.cRexOperandSizeFixed = _CheckControl()
        self.cStackDispSizeVariants = _CheckControl()
        self.cInterInstructionGaps = _CheckControl()
        self.cTrackBasicBlockSequences = _CheckControl()
        self.cImmediateParam = _CheckControl()
        self.cGpImmParam = _CheckControl()
        self.cSImmParam = _CheckControl()
        self.cSDisplacementParam = _CheckControl()
        self.cGpDisplacementParam = _CheckControl()
        self.iAX = _CheckControl()
        self.iDX = _CheckControl()
        self.iCX = _CheckControl()
        self.iBX = _CheckControl()
        self.iSI = _CheckControl()
        self.iDI = _CheckControl()
        self.iSP = _CheckControl()
        self.iBP = _CheckControl()
        self.iR8 = _CheckControl()
        self.iR9 = _CheckControl()
        self.iR10 = _CheckControl()
        self.iR11 = _CheckControl()
        self.iR12 = _CheckControl()
        self.iR13 = _CheckControl()
        self.iR14 = _CheckControl()
        self.iR15 = _CheckControl()

        self._gp_groups = [
            (self.iAX, _AX),
            (self.iDX, _DX),
            (self.iCX, _CX),
            (self.iBX, _BX),
            (self.iSI, _SI),
            (self.iDI, _DI),
            (self.iR8, _R8),
            (self.iR9, _R9),
            (self.iR10, _R10),
            (self.iR11, _R11),
            (self.iR12, _R12),
            (self.iR13, _R13),
            (self.iR14, _R14),
            (self.iR15, _R15),
        ]
        self._sp_groups = [(self.iSP, _SP), (self.iBP, _BP)]
        self.gp_chk_regs = [control for control, _ in self._gp_groups]
        self.sp_chk_regs = [control for control, _ in self._sp_groups]
        self._checkbox_widgets = {}
        self._address_buttons = []
        self._offset_buttons = []

    def Compile(self):
        return True

    def Execute(self):
        dialog = QtWidgets.QDialog()
        dialog.setWindowTitle(f"Code pattern generator for IDA. v{self.version}")
        dialog.setModal(True)
        dialog.setSizeGripEnabled(True)
        dialog.resize(920, 760)
        dialog.setMinimumSize(560, 420)

        main_layout = QtWidgets.QVBoxLayout(dialog)
        scroll_area = QtWidgets.QScrollArea()
        scroll_area.setWidgetResizable(True)
        content = QtWidgets.QWidget()
        content_layout = QtWidgets.QVBoxLayout(content)
        content_layout.setAlignment(QtCore.Qt.AlignmentFlag.AlignTop)

        self._checkbox_widgets = {}
        registers_group = self._registers_group()
        address_group, self._address_buttons = self._radio_group(
            "Address",
            [
                "Full address parametrisation",
                "Parameterize first 3 bytes of address (32bit)",
                "Parameterize first 2 bytes of address (32bit)",
            ],
            self.address_parameterization_mode,
        )
        offset_group, self._offset_buttons = self._radio_group(
            "Code offset",
            [
                "Full offset parametrisation",
                "Parameterize first 3 bytes of offset",
                "Parameterize first 2 bytes of offset",
            ],
            self.offset_parameterization_mode,
        )
        for group in (
            registers_group,
            address_group,
            offset_group,
            self._checkbox_group(
                "Pattern optimization",
                [
                    ("Alternatives with same low 4 bits are folding", self.cFoldSameLow4bit),
                    ("Alternatives with same high 4 bits are folding", self.cFoldSameHigh4bit),
                    ("Strip trailing wildcards", self.cStripWildCards),
                    ("Branch short/near encoding variants", self.cBranchEncodingVariants),
                    ("Weighted block voting (strong blocks only)", self.cWeightedBlockVoting),
                    ("Atom governor (keep a fixed-byte anchor per block)", self.cAtomGovernor),
                    ("Hold REX.W fixed (operand-size precise)", self.cRexOperandSizeFixed),
                    ("Stack-frame disp8/disp32 size variants", self.cStackDispSizeVariants),
                    ("Inter-instruction gap wildcards (tolerate inserted NOPs/padding)", self.cInterInstructionGaps),
                ],
            ),
            self._checkbox_group(
                "Immediate value",
                [
                    ("All constants parametrisation", self.cImmediateParam),
                    ("SP/BP constants parametrisation", self.cSImmParam),
                    ("GP registers constants parametrisation", self.cGpImmParam),
                ],
            ),
            self._checkbox_group(
                "Displacement",
                [
                    ("SP/BP displacement parametrisation", self.cSDisplacementParam),
                    ("GP displacement parametrisation", self.cGpDisplacementParam),
                ],
            ),
        ):
            content_layout.addWidget(group)

        content_layout.addStretch(1)
        scroll_area.setWidget(content)
        main_layout.addWidget(scroll_area)

        buttons = QtWidgets.QDialogButtonBox(
            QtWidgets.QDialogButtonBox.StandardButton.Ok | QtWidgets.QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        main_layout.addWidget(buttons)

        self._apply_master(self.gp_chk_regs, self.cGpRegistersParam.checked)
        self._apply_master(self.sp_chk_regs, self.cSRegistersParam.checked)

        try:
            if dialog.exec() != QtWidgets.QDialog.DialogCode.Accepted:
                return 0
            self._sync_from_widgets()
            return 1
        finally:
            self._checkbox_widgets.clear()
            self._address_buttons = []
            self._offset_buttons = []

    def set_default_check_box_values(self):
        self.cGpRegistersParam.checked = self.is_gp_enabled
        self.cSRegistersParam.checked = self.is_sp_enabled
        self.cFoldSameHigh4bit.checked = True
        self.cFoldSameLow4bit.checked = True
        self.cSImmParam.checked = True
        self.cStripWildCards.checked = True
        self.cBranchEncodingVariants.checked = True
        self.cWeightedBlockVoting.checked = True
        self.cAtomGovernor.checked = True
        self.cRexOperandSizeFixed.checked = True
        self.cStackDispSizeVariants.checked = True
        self.cSDisplacementParam.checked = True
        self.check_all_gp(self.is_gp_enabled)
        self.check_all_sp(self.is_sp_enabled)

    def check_all_gp(self, state, update=False):
        self.gp_regs = self._check_all(self._gp_groups, self.gp_regs, state, update)

    def check_all_sp(self, state, update=False):
        self.sp_regs = self._check_all(self._sp_groups, self.sp_regs, state, update)

    def fill_gp_collection_by_control_state(self, control, regs):
        self.gp_regs = _with_regs(self.gp_regs, regs, control.checked)

    def fill_sp_collection_by_control_state(self, control, regs):
        self.sp_regs = _with_regs(self.sp_regs, regs, control.checked)

    def _check_all(self, groups, current, state, update):
        for control, _ in groups:
            control.checked = state
            if update:
                self._set_widget_checked(control, state)
        return _with_regs(current, [reg for _, regs in groups for reg in regs], True) if state else []

    def _registers_group(self):
        group = QtWidgets.QGroupBox("Registers")
        layout = QtWidgets.QVBoxLayout(group)
        gp_master = self._checkbox("GP registers parametrisation", self.cGpRegistersParam)
        sp_master = self._checkbox("SP/BP registers parametrisation", self.cSRegistersParam)
        gp_master.toggled.connect(lambda enabled: self._apply_master(self.gp_chk_regs, enabled))
        sp_master.toggled.connect(lambda enabled: self._apply_master(self.sp_chk_regs, enabled))
        layout.addWidget(gp_master)
        layout.addWidget(sp_master)
        layout.addWidget(
            self._selector_group(
                "GP selector",
                [
                    ("(E/R/H/L)AX", self.iAX),
                    ("(E/R/H/L)DX", self.iDX),
                    ("(E/R/H/L)CX", self.iCX),
                    ("(E/R/H/L)BX", self.iBX),
                    ("(E/R/H/L)SI", self.iSI),
                    ("(E/R/H/L)DI", self.iDI),
                ],
                3,
            )
        )
        layout.addWidget(
            self._selector_group(
                "GP64 selector",
                [
                    ("(R/D/W)R8", self.iR8),
                    ("(R/D/W)R9", self.iR9),
                    ("(R/D/W)R10", self.iR10),
                    ("(R/D/W)R11", self.iR11),
                    ("(R/D/W)R12", self.iR12),
                    ("(R/D/W)R13", self.iR13),
                    ("(R/D/W)R14", self.iR14),
                    ("(R/D/W)R15", self.iR15),
                ],
                4,
            )
        )
        layout.addWidget(self._selector_group("SP selector", [("(E/R/H/L)SP", self.iSP), ("(E/R/H/L)BP", self.iBP)], 2))
        return group

    def _selector_group(self, title, controls, columns):
        group = QtWidgets.QGroupBox(title)
        layout = QtWidgets.QGridLayout(group)
        for index, (label, control) in enumerate(controls):
            layout.addWidget(self._checkbox(label, control), index // columns, index % columns)
        return group

    def _checkbox_group(self, title, controls):
        group = QtWidgets.QGroupBox(title)
        layout = QtWidgets.QVBoxLayout(group)
        for label, control in controls:
            layout.addWidget(self._checkbox(label, control))
        return group

    def _radio_group(self, title, labels, checked_index):
        group = QtWidgets.QGroupBox(title)
        layout = QtWidgets.QVBoxLayout(group)
        buttons = []
        for index, label in enumerate(labels):
            button = QtWidgets.QRadioButton(label)
            button.setChecked(index == checked_index)
            layout.addWidget(button)
            buttons.append(button)
        return group, buttons

    def _checkbox(self, label, control):
        checkbox = QtWidgets.QCheckBox(label)
        checkbox.setChecked(control.checked)
        self._checkbox_widgets[id(control)] = checkbox
        return checkbox

    def _set_widget_checked(self, control, state):
        if (widget := self._checkbox_widgets.get(id(control))) is not None:
            widget.setChecked(state)

    def _apply_master(self, controls, enabled):
        for control in controls:
            if (widget := self._checkbox_widgets.get(id(control))) is not None:
                widget.setEnabled(bool(enabled))
                widget.setChecked(bool(enabled))

    def _sync_from_widgets(self):
        for control in self._all_controls():
            if (widget := self._checkbox_widgets.get(id(control))) is not None:
                control.checked = widget.isChecked()
        self.address_parameterization_mode = self._checked_button_index(self._address_buttons)
        self.offset_parameterization_mode = self._checked_button_index(self._offset_buttons)
        self.is_gp_enabled = self.cGpRegistersParam.checked
        self.is_sp_enabled = self.cSRegistersParam.checked
        self.gp_regs = []
        self.sp_regs = []
        for control, regs in self._gp_groups:
            self.fill_gp_collection_by_control_state(control, regs)
        for control, regs in self._sp_groups:
            self.fill_sp_collection_by_control_state(control, regs)

    def _all_controls(self):
        return [value for value in vars(self).values() if isinstance(value, _CheckControl)]

    @staticmethod
    def _checked_button_index(buttons):
        return next((index for index, button in enumerate(buttons) if button.isChecked()), 0)
