"""QTreeWidget: module → submodule → file → **test function** hierarchy,
with cascading checkboxes for run selection.

Structure comes from a filesystem walk of tests/ (not `pytest
--collect-only`, which would import every module and drag in DUT concerns
just to draw a picker). The per-file test functions and their
descriptions come from the test catalog (src/catalog.py), so selecting a
test can show exactly what it checks and its RFC connection.

Each node carries:
- a `target` (pytest path or nodeid, e.g. "tests/ip" or
  "tests/ip/test_x.py::test_a") used to build the run, and
- test nodes additionally carry their catalog `TestSpec` for the details
  panel.

Checkboxes cascade: checking a parent checks every descendant; a parent
shows a partial (tri-state) check when only some children are checked.
`checked_targets()` returns the minimal covering set (a checked node whose
parent is also fully checked is redundant — the parent's target covers it).
"""
from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QHBoxLayout,
    QPushButton,
    QTabWidget,
    QTreeWidget,
    QTreeWidgetItem,
    QWidget,
)

from src import catalog, paths
from src.catalog import TestSpec

_TARGET_ROLE = Qt.ItemDataRole.UserRole
_SPEC_ROLE = Qt.ItemDataRole.UserRole + 1

_CHECKED = Qt.CheckState.Checked
_UNCHECKED = Qt.CheckState.Unchecked
_PARTIAL = Qt.CheckState.PartiallyChecked


def _display_name(name: str) -> str:
    """Row label: the `test_` prefix is on every row, so it carries nothing.
    Targets (what pytest runs) keep the real name."""
    return name.removeprefix("test_")


def module_dirs() -> list[Path]:
    """Test modules (icmp, ip, proxy, tcp, ...) under tests/, sorted."""
    tests_root = paths.tests_root()
    if not tests_root.exists():
        return []
    return sorted(p for p in tests_root.iterdir() if p.is_dir() and not p.name.startswith("_"))


class TestTreeWidget(QTreeWidget):
    """The test tree. With `module=None` it shows every module; with a module
    name it shows only that module's contents (the module itself is the
    enclosing tab, so it gets no row of its own)."""

    def __init__(
        self,
        parent=None,
        *,
        module: str | None = None,
        sub: str | None = None,
        loose_only: bool = False,
    ) -> None:
        super().__init__(parent)
        self._module = module
        self._sub = sub  # a sub-category folder (tcp/syn): shown as its own tab
        self._loose_only = loose_only  # only the module's own files, no sub-folders
        self.setHeaderLabels(["Test"])
        # Presentation only, but the tree is the window's densest widget:
        # a taller uniform row and a shallower indent keep four levels of
        # nesting legible without a horizontal scrollbar, and the animated
        # expand makes a cascade of check marks readable as it happens.
        self.setIndentation(16)
        self.setUniformRowHeights(True)
        self.setAnimated(True)
        self.setExpandsOnDoubleClick(True)
        self.header().setStretchLastSection(True)
        self._populate()
        self.itemChanged.connect(self._on_item_changed)

    def _populate(self) -> None:
        self.clear()
        tests_root = paths.tests_root()
        if not tests_root.exists():
            return
        if self._module is not None:
            scope_dir = tests_root / self._module
            if self._sub is not None:
                scope_dir = scope_dir / self._sub
            if scope_dir.is_dir():
                self._populate_dir(
                    scope_dir, self.invisibleRootItem(), module=self._module, submodule=self._sub
                )
            self.expandToDepth(0)
            return
        for module_dir in module_dirs():
            module_item = self._make_item(module_dir.name, target=f"tests/{module_dir.name}")
            self.addTopLevelItem(module_item)
            self._populate_dir(module_dir, module_item, module=module_dir.name, submodule=None)
        self.expandToDepth(1)

    def _populate_dir(
        self, directory: Path, parent_item: QTreeWidgetItem, *, module: str, submodule: str | None
    ) -> None:
        for entry in sorted(directory.iterdir()):
            if entry.is_dir() and not entry.name.startswith("_"):
                if self._loose_only and parent_item is self.invisibleRootItem():
                    continue
                rel_dir = entry.relative_to(paths.project_root()).as_posix()
                sub_item = self._make_item(entry.name, target=rel_dir)
                parent_item.addChild(sub_item)
                self._populate_dir(entry, sub_item, module=module, submodule=entry.name)
            elif entry.is_file() and entry.name.startswith("test_") and entry.suffix == ".py":
                rel_path = entry.relative_to(paths.project_root()).as_posix()
                file_item = self._make_item(_display_name(entry.stem), target=rel_path)
                parent_item.addChild(file_item)
                self._add_test_children(entry, file_item, rel_path=rel_path)

    def _add_test_children(self, file_path: Path, file_item: QTreeWidgetItem, *, rel_path: str) -> None:
        for spec in catalog.specs_for_rel_path(rel_path):
            test_item = self._make_item(_display_name(spec.test), target=f"{rel_path}::{spec.test}")
            test_item.setData(0, _SPEC_ROLE, spec)
            test_item.setToolTip(0, f"{spec.title}\n{spec.rfc}\nroles: {spec.role_labels}")
            file_item.addChild(test_item)

    def _make_item(self, label: str, *, target: str) -> QTreeWidgetItem:
        item = QTreeWidgetItem([label])
        item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
        item.setCheckState(0, _UNCHECKED)
        item.setData(0, _TARGET_ROLE, target)
        return item

    # --- checkbox cascade --------------------------------------------------

    def _on_item_changed(self, item: QTreeWidgetItem, column: int) -> None:
        if column != 0:
            return
        # Programmatic setCheckState re-emits itemChanged; block to avoid
        # recursion while we propagate down and roll up.
        self.blockSignals(True)
        try:
            state = item.checkState(0)
            if state != _PARTIAL:
                self._set_descendants(item, state)
            self._refresh_ancestors(item)
        finally:
            self.blockSignals(False)

    def _set_descendants(self, item: QTreeWidgetItem, state: Qt.CheckState) -> None:
        for i in range(item.childCount()):
            child = item.child(i)
            child.setCheckState(0, state)
            self._set_descendants(child, state)

    def _refresh_ancestors(self, item: QTreeWidgetItem) -> None:
        parent = item.parent()
        while parent is not None:
            states = [parent.child(i).checkState(0) for i in range(parent.childCount())]
            if all(s == _CHECKED for s in states):
                parent.setCheckState(0, _CHECKED)
            elif all(s == _UNCHECKED for s in states):
                parent.setCheckState(0, _UNCHECKED)
            else:
                parent.setCheckState(0, _PARTIAL)
            parent = parent.parent()

    # --- queries -----------------------------------------------------------

    @staticmethod
    def spec_of(item: QTreeWidgetItem | None) -> TestSpec | None:
        if item is None:
            return None
        data = item.data(0, _SPEC_ROLE)
        return data if isinstance(data, TestSpec) else None

    def checked_targets(self) -> list[str]:
        """Minimal set of pytest targets covering the checked selection: a
        fully-checked node whose parent is NOT fully checked (so the parent's
        broader target doesn't already cover it)."""
        targets: list[str] = []

        def walk(item: QTreeWidgetItem) -> None:
            parent = item.parent()
            parent_fully_checked = parent is not None and parent.checkState(0) == _CHECKED
            if item.checkState(0) == _CHECKED and not parent_fully_checked:
                targets.append(item.data(0, _TARGET_ROLE))
                return  # descendants are covered by this target
            for i in range(item.childCount()):
                walk(item.child(i))

        for i in range(self.topLevelItemCount()):
            walk(self.topLevelItem(i))
        return targets

    def checked_specs(self) -> list[TestSpec]:
        """Catalog specs of every checked *test-function* node (for the
        role-mismatch warning)."""
        specs: list[TestSpec] = []

        def walk(item: QTreeWidgetItem) -> None:
            if item.checkState(0) == _CHECKED:
                spec = self.spec_of(item)
                if spec is not None:
                    specs.append(spec)
            for i in range(item.childCount()):
                walk(item.child(i))

        for i in range(self.topLevelItemCount()):
            walk(self.topLevelItem(i))
        return specs


# Protocol names read as acronyms; other modules keep their folder name.
_ACRONYM_MODULES = {"icmp", "ip", "tcp", "udp"}


def module_label(module: str) -> str:
    return module.upper() if module in _ACRONYM_MODULES else module


def _subdirs(module_dir: Path) -> list[Path]:
    return sorted(p for p in module_dir.iterdir() if p.is_dir() and not p.name.startswith("_"))


def _has_loose_tests(module_dir: Path) -> bool:
    return any(p.is_file() and p.name.startswith("test_") and p.suffix == ".py" for p in module_dir.iterdir())


class TestSuiteTabs(QTabWidget):
    """Modules as tabs; a module with sub-categories (tcp: congestion,
    state_machine, syn, ...) holds a nested row of tabs, one tree each.
    Exposes the same selection API as the tree so the window treats the
    picker as one widget."""

    # (current, previous) of whichever tree changed, or the newly shown
    # tree's current item on a tab switch, so a details panel always
    # follows what the operator can see.
    currentItemChanged = Signal(object, object)

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._trees: list[TestTreeWidget] = []
        self._by_module: dict[str, QWidget] = {}
        self._module_trees: dict[str, list[TestTreeWidget]] = {}
        # "Select all" for this row of tabs: every module.
        self.setCornerWidget(self._selection_buttons(lambda checked: self.set_all_checked(checked)))
        for module_dir in module_dirs():
            self.addTab(self._build_module(module_dir), module_label(module_dir.name))
        self.currentChanged.connect(lambda _index: self._announce_current())

    @staticmethod
    def _selection_buttons(apply) -> QWidget:
        """Select all / Clear, parked at the end of the tab row they act on."""
        box = QWidget()
        layout = QHBoxLayout(box)
        layout.setContentsMargins(8, 0, 0, 0)
        layout.setSpacing(6)
        for text, checked in (("Select all", True), ("Clear", False)):
            button = QPushButton(text)
            button.clicked.connect(lambda _=False, c=checked: apply(c))
            layout.addWidget(button)
        return box

    def _new_tree(self, module: str, **scope) -> TestTreeWidget:
        tree = TestTreeWidget(module=module, **scope)
        self._module_trees.setdefault(module, []).append(tree)
        tree.currentItemChanged.connect(lambda cur, prev: self.currentItemChanged.emit(cur, prev))
        self._trees.append(tree)
        return tree

    def _build_module(self, module_dir: Path) -> QWidget:
        name = module_dir.name
        subs = _subdirs(module_dir)
        if not subs:
            widget: QWidget = self._new_tree(name)
        else:
            nested = QTabWidget()
            nested.setDocumentMode(True)
            if _has_loose_tests(module_dir):
                nested.addTab(self._new_tree(name, loose_only=True), "general")
            for sub in subs:
                nested.addTab(self._new_tree(name, sub=sub.name), sub.name)
            nested.currentChanged.connect(lambda _index: self._announce_current())
            # "Select all" for this row: every sub-category of this module.
            nested.setCornerWidget(
                self._selection_buttons(lambda checked, m=name: self.set_all_checked(checked, m))
            )
            widget = nested
        self._by_module[name] = widget
        return widget

    def _announce_current(self) -> None:
        tree = self.current_tree()
        if tree is not None:
            self.currentItemChanged.emit(tree.currentItem(), None)

    def current_tree(self) -> TestTreeWidget | None:
        widget = self.currentWidget()
        if isinstance(widget, QTabWidget):
            widget = widget.currentWidget()
        return widget if isinstance(widget, TestTreeWidget) else None

    def trees(self) -> list[TestTreeWidget]:
        return list(self._trees)

    def tree_for(self, module: str, sub: str | None = None) -> TestTreeWidget | None:
        """The tree for a folder under tests/ (e.g. "tcp", "syn"), whatever
        the tab's display label is. On a module that has sub-categories,
        `sub=None` means its loose "general" tests."""
        widget = self._by_module.get(module)
        if isinstance(widget, QTabWidget):
            label = sub if sub is not None else "general"
            for i in range(widget.count()):
                if widget.tabText(i) == label:
                    inner = widget.widget(i)
                    return inner if isinstance(inner, TestTreeWidget) else None
            return None
        return widget if isinstance(widget, TestTreeWidget) and sub is None else None

    def set_all_checked(self, checked: bool, module: str | None = None) -> None:
        """Check (or clear) every test: in one module's sub-categories when
        `module` is given, otherwise in every module. Checking a tree's
        top-level rows cascades to their descendants."""
        state = _CHECKED if checked else _UNCHECKED
        trees = self._module_trees.get(module, []) if module is not None else self._trees
        for tree in trees:
            for i in range(tree.topLevelItemCount()):
                tree.topLevelItem(i).setCheckState(0, state)

    @staticmethod
    def spec_of(item: QTreeWidgetItem | None) -> TestSpec | None:
        return TestTreeWidget.spec_of(item)

    def checked_targets(self) -> list[str]:
        return [t for tree in self._trees for t in tree.checked_targets()]

    def checked_specs(self) -> list[TestSpec]:
        return [s for tree in self._trees for s in tree.checked_specs()]
