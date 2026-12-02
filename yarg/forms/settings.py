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


_KEEP_HIGH_BYTES_TIP = (
    "Addresses in one binary usually share their high bytes. Keeping them makes the rule "
    "stricter; wildcarding everything survives a rebuild at a different base."
)

# Tooltip per option, keyed by the name of its control attribute.
_TIPS = {
    "cGpRegistersParam": "A rebuilt variant often uses different registers for the same code. "
    "Ticked registers match any register in that position.",
    "cSRegistersParam": "Also let SP/BP positions match any register. Rarely needed: compilers "
    "use the stack registers the same way across builds.",
    "cFoldSameLow4bit": "Write a complete set of 16 alternatives as one nibble wildcard, e.g. 5?. "
    "Shorter rule, same matches.",
    "cFoldSameHigh4bit": "Write a complete set of 16 alternatives as one nibble wildcard, e.g. ?5. "
    "Shorter rule, same matches.",
    "cStripWildCards": "Drop wildcard bytes at the end of a pattern; they match anything anyway.",
    "cBranchEncodingVariants": "A jump is encoded short or near depending on how far the target is. "
    "Match both, so the rule survives code moving around.",
    "cWeightedBlockVoting": "Function rules use only basic blocks with at least 8 fixed bytes and "
    "need a majority of them. Fewer false positives and more variants matched.",
    "cAtomGovernor": "YARA needs a few fixed bytes per pattern to scan quickly. If wildcards leave "
    "none, hold the registers of one instruction fixed.",
    "cRexOperandSizeFixed": "Stop a 64-bit operation from also matching its 32-bit form.",
    "cStackDispSizeVariants": "A local variable's offset is stored in 1 or 4 bytes depending on the "
    "frame size. Match both, so the rule survives a changed stack frame.",
    "cInterInstructionGaps": "Tolerate padding or junk inserted between instructions. Makes rules "
    "looser, so it is off by default.",
    "cPickInstructions": "Show the instructions and let you untick the ones to leave out. Each "
    "run you leave out becomes a jump, so the rule anchors on the distinctive instructions and "
    "survives the code between them changing. Generic instructions start unticked.",
    "cMultiSample": "Pick other samples of the same family. Each pattern is loosened only where "
    "needed to match all of them too, and code they do not share is left out, so the rule covers "
    "the variants you have without wildcarding everything.",
    "cImmediateParam": "Match any value for every constant. Use when keys or sizes change between "
    "variants; it removes many fixed bytes.",
    "cSImmParam": "Match any value for constants added to or subtracted from SP/BP (the frame size).",
    "cGpImmParam": "Match any value for constants used with a general-purpose register.",
    "cSDisplacementParam": "Match any offset for local variables and stack arguments.",
    "cGpDisplacementParam": "Match any offset from a general-purpose register, e.g. structure fields. "
    "Field offsets are often characteristic, so this is off by default.",
}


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
        self.cPickInstructions = _CheckControl()
        self.cMultiSample = _CheckControl()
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
        dialog.setWindowTitle(f"YarG rule settings (v{self.version})")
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
        self._control_names = {id(control): name for name, control in self._named_controls()}
        registers_group = self._registers_group()
        address_group, self._address_buttons = self._radio_group(
            "Absolute addresses",
            [
                "Wildcard the whole address",
                "Keep the highest byte, wildcard the rest",
                "Keep the two highest bytes, wildcard the rest",
            ],
            self.address_parameterization_mode,
        )
        offset_group, self._offset_buttons = self._radio_group(
            "Relative offsets (call and jump targets, RIP-relative data)",
            [
                "Wildcard the whole offset",
                "Keep the highest byte, wildcard the rest",
                "Keep the two highest bytes, wildcard the rest",
            ],
            self.offset_parameterization_mode,
        )
        for group in (
            registers_group,
            address_group,
            offset_group,
            self._checkbox_group(
                "Pattern options",
                [
                    ("Fold a full set of alternatives into X?", self.cFoldSameLow4bit),
                    ("Fold a full set of alternatives into ?X", self.cFoldSameHigh4bit),
                    ("Strip trailing wildcards", self.cStripWildCards),
                    ("Match both short and near branch encodings", self.cBranchEncodingVariants),
                    ("Function rules: vote with strong blocks only", self.cWeightedBlockVoting),
                    ("Keep a fixed-byte anchor in every block", self.cAtomGovernor),
                    ("Keep the operand size fixed (REX.W)", self.cRexOperandSizeFixed),
                    ("Match both 1-byte and 4-byte stack offsets", self.cStackDispSizeVariants),
                    ("Allow up to 4 inserted bytes between instructions", self.cInterInstructionGaps),
                    ("Choose which instructions to keep (selection and basic block)", self.cPickInstructions),
                    ("Also match other samples (choose files)", self.cMultiSample),
                ],
            ),
            self._checkbox_group(
                "Constants",
                [
                    ("Wildcard all constants", self.cImmediateParam),
                    ("Wildcard constants used with stack registers", self.cSImmParam),
                    ("Wildcard constants used with general-purpose registers", self.cGpImmParam),
                ],
            ),
            self._checkbox_group(
                "Memory offsets",
                [
                    ("Wildcard stack-frame offsets, e.g. [rbp-8]", self.cSDisplacementParam),
                    ("Wildcard offsets from other registers, e.g. [rax+10h]", self.cGpDisplacementParam),
                ],
            ),
        ):
            content_layout.addWidget(group)

        content_layout.addStretch(1)
        scroll_area.setWidget(content)
        main_layout.addWidget(scroll_area)

        standard = QtWidgets.QDialogButtonBox.StandardButton
        buttons = QtWidgets.QDialogButtonBox(standard.Ok | standard.Cancel | standard.RestoreDefaults)
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        buttons.button(standard.RestoreDefaults).clicked.connect(self._restore_defaults)
        main_layout.addWidget(buttons)

        self._apply_master(self.gp_chk_regs, self.cGpRegistersParam.checked, check=False)
        self._apply_master(self.sp_chk_regs, self.cSRegistersParam.checked, check=False)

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
        gp_master = self._checkbox("Wildcard general-purpose registers", self.cGpRegistersParam)
        sp_master = self._checkbox("Wildcard stack registers (SP/BP)", self.cSRegistersParam)
        gp_master.toggled.connect(lambda enabled: self._apply_master(self.gp_chk_regs, enabled))
        sp_master.toggled.connect(lambda enabled: self._apply_master(self.sp_chk_regs, enabled))
        layout.addWidget(gp_master)
        layout.addWidget(sp_master)
        layout.addWidget(
            self._selector_group(
                "General-purpose registers",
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
                "Extended registers (R8-R15)",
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
        layout.addWidget(
            self._selector_group("Stack registers", [("(E/R/H/L)SP", self.iSP), ("(E/R/H/L)BP", self.iBP)], 2)
        )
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
            button.setToolTip(_KEEP_HIGH_BYTES_TIP)
            layout.addWidget(button)
            buttons.append(button)
        return group, buttons

    def _checkbox(self, label, control):
        checkbox = QtWidgets.QCheckBox(label)
        checkbox.setChecked(control.checked)
        checkbox.setToolTip(_TIPS.get(self._control_names[id(control)], ""))
        self._checkbox_widgets[id(control)] = checkbox
        return checkbox

    def _set_widget_checked(self, control, state):
        if (widget := self._checkbox_widgets.get(id(control))) is not None:
            widget.setChecked(state)

    def _apply_master(self, controls, enabled, check=True):
        for control in controls:
            if (widget := self._checkbox_widgets.get(id(control))) is not None:
                widget.setEnabled(bool(enabled))
                if check:
                    widget.setChecked(bool(enabled))

    def _sync_from_widgets(self):
        for _, control in self._named_controls():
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

    def _named_controls(self):
        return [(name, value) for name, value in vars(self).items() if isinstance(value, _CheckControl)]

    def _restore_defaults(self):
        defaults = SettingsDialog()
        defaults.set_default_check_box_values()
        # Masters come first in attribute order, so their toggle handlers run before the registers are set.
        for name, control in self._named_controls():
            self._set_widget_checked(control, getattr(defaults, name).checked)
        for buttons, mode in (
            (self._address_buttons, defaults.address_parameterization_mode),
            (self._offset_buttons, defaults.offset_parameterization_mode),
        ):
            for index, button in enumerate(buttons):
                button.setChecked(index == mode)

    @staticmethod
    def _checked_button_index(buttons):
        return next((index for index, button in enumerate(buttons) if button.isChecked()), 0)
