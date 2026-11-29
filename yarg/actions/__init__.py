from dataclasses import dataclass

import ida_kernwin as kw

from .create_from_function import CreatePatternFromFunctionHandler
from .create_from_selection import CreatePatternFromSelectedCodeHandler
from .create_from_single_basic_block import CreatePatternFromSelectedBasicBlockHandler
from .create_from_single_instr import CreatePatternFromSelectedInstructionHandler


POPUP_PATH = "YarG for Yara/"
ACTION_PREFIX = "YargForYara:"


@dataclass(frozen=True)
class ActionSpec:
    handler: type[kw.action_handler_t]
    text: str
    shortcut: str | None = None


DEFAULT_ACTIONS = (
    ActionSpec(CreatePatternFromSelectedCodeHandler, "Create YARA rule from selected range", "Ctrl+Alt+R"),
    ActionSpec(CreatePatternFromFunctionHandler, "Create YARA rule from selected function", "Ctrl+Alt+F"),
    ActionSpec(CreatePatternFromSelectedInstructionHandler, "Create YARA rule from selected instruction", "Ctrl+Alt+I"),
    ActionSpec(CreatePatternFromSelectedBasicBlockHandler, "Create YARA rule from selected basic block", "Ctrl+Alt+B"),
)


class Hooks(kw.UI_Hooks):
    def __init__(self, actions_manager):
        super().__init__()
        self._actions_manager = actions_manager

    def populating_widget_popup(self, widget, popup_handle, ctx=None):
        if kw.get_widget_type(widget) not in (kw.BWN_DISASM, kw.BWN_DISASM_ARROWS):
            return
        for action_desc in self._actions_manager.actions:
            kw.attach_action_to_popup(widget, popup_handle, action_desc.name, POPUP_PATH)


class ActionsManager:
    def __init__(self):
        self._actions: list[kw.action_desc_t] = []

    @property
    def actions(self) -> tuple[kw.action_desc_t, ...]:
        return tuple(self._actions)

    def register_defaults(self) -> bool:
        for spec in DEFAULT_ACTIONS:
            if not self.register(spec):
                self.unregister_all()
                return False
        return True

    def register(self, spec: ActionSpec) -> bool:
        action_name = self.action_name(spec)
        kw.unregister_action(action_name)
        action_desc = kw.action_desc_t(action_name, spec.text, spec.handler(), spec.shortcut)
        if not kw.register_action(action_desc):
            return False
        self._actions.append(action_desc)
        return True

    def unregister_all(self) -> None:
        for action_desc in reversed(self._actions):
            kw.unregister_action(action_desc.name)
        self._actions.clear()

    @staticmethod
    def action_name(spec: ActionSpec) -> str:
        return f"{ACTION_PREFIX}{spec.handler.__name__}"
