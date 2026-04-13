"""Static analysis: detect lock ordering violations that could cause deadlocks.

Scans Python source files for nested lock acquisitions that violate the
lock hierarchy defined in THREADING.md:

    state.lock (order 1)  >  state.alert_lock (order 2)  >  self._lock (order 3)

Violations detected:
1. Acquiring state.lock while inside state.alert_lock block
2. Acquiring state.lock while inside self._lock block (in same function)
3. Re-acquiring state.lock while already inside state.lock (non-reentrant deadlock)

This is a lightweight AST-based check, not a full data-flow analysis.
It catches the most common patterns. Runtime detection via OrderedLock
(enabled in conftest.py) catches the rest.
"""

import ast
import os
import pytest

# Lock hierarchy: lower order = acquire first. Acquiring a lower-order lock
# while holding a higher-order lock is a violation.
LOCK_ORDER = {
    "state.lock": 1,
    "state.alert_lock": 2,
    "self._lock": 3,
}

# Files to skip (vendored, generated, test fixtures)
SKIP_DIRS = {"__pycache__", ".git", "node_modules", "web/frontend", "tests", "venv", ".venv", "env"}


def _find_python_files(root):
    """Find all .py files under root, excluding SKIP_DIRS."""
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        rel = os.path.relpath(dirpath, root)
        if any(rel.startswith(s) for s in SKIP_DIRS):
            continue
        for fn in filenames:
            if fn.endswith(".py"):
                yield os.path.join(dirpath, fn)


def _extract_lock_attr(node):
    """Extract lock name from a `with X:` statement's context expression.

    Handles:
      - state.lock        -> "state.lock"
      - state.alert_lock  -> "state.alert_lock"
      - self._lock        -> "self._lock"
    """
    if isinstance(node, ast.Attribute):
        if isinstance(node.value, ast.Name):
            return f"{node.value.id}.{node.attr}"
    return None


class LockNestingVisitor(ast.NodeVisitor):
    """AST visitor that detects nested lock acquisitions within a function."""

    def __init__(self, filepath):
        self.filepath = filepath
        self.violations = []
        self._lock_stack = []  # Stack of (lock_name, line_no)

    def visit_FunctionDef(self, node):
        """Reset lock stack per function (locks don't span functions)."""
        saved = self._lock_stack
        self._lock_stack = []
        self.generic_visit(node)
        self._lock_stack = saved

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_With(self, node):
        """Check `with` statements for lock acquisitions."""
        acquired_locks = []

        for item in node.items:
            lock_name = _extract_lock_attr(item.context_expr)
            if lock_name and lock_name in LOCK_ORDER:
                new_order = LOCK_ORDER[lock_name]

                # Check against all currently held locks
                for held_name, held_line in self._lock_stack:
                    held_order = LOCK_ORDER.get(held_name, 999)

                    # Violation: acquiring a lock with LOWER order number
                    # while holding one with HIGHER order number
                    if new_order < held_order:
                        self.violations.append(
                            f"{self.filepath}:{node.lineno}: "
                            f"Lock ordering violation: acquiring {lock_name} "
                            f"(order={new_order}) while holding {held_name} "
                            f"(order={held_order}, acquired line {held_line})"
                        )

                    # Violation: re-acquiring the SAME non-reentrant lock
                    if lock_name == held_name:
                        self.violations.append(
                            f"{self.filepath}:{node.lineno}: "
                            f"Re-entrant deadlock: acquiring {lock_name} "
                            f"while already holding it (acquired line {held_line})"
                        )

                acquired_locks.append((lock_name, node.lineno))
                self._lock_stack.append((lock_name, node.lineno))

        # Visit children (the body of the with statement)
        self.generic_visit(node)

        # Pop acquired locks
        for _ in acquired_locks:
            self._lock_stack.pop()


def _scan_file(filepath):
    """Parse a Python file and return lock ordering violations."""
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            source = f.read()
        tree = ast.parse(source, filename=filepath)
    except (SyntaxError, UnicodeDecodeError):
        return []

    visitor = LockNestingVisitor(filepath)
    visitor.visit(tree)
    return visitor.violations


class TestLockOrdering:
    """Static analysis tests for lock ordering violations."""

    @pytest.fixture(scope="class")
    def project_root(self):
        return os.path.join(os.path.dirname(__file__), "..")

    @pytest.fixture(scope="class")
    def all_violations(self, project_root):
        """Scan entire codebase for lock ordering violations."""
        violations = []
        for filepath in _find_python_files(project_root):
            violations.extend(_scan_file(filepath))
        return violations

    def test_no_lock_ordering_violations(self, all_violations):
        """Ensure no lock ordering violations exist in the codebase.

        Lock hierarchy (from THREADING.md):
          state.lock (1) > state.alert_lock (2) > self._lock (3)

        Always acquire in ascending order. Never acquire a lower-order
        lock while holding a higher-order one.
        """
        if all_violations:
            msg = f"Found {len(all_violations)} lock ordering violation(s):\n"
            msg += "\n".join(f"  {v}" for v in all_violations)
            pytest.fail(msg)

    def test_no_reentrant_state_lock(self, all_violations):
        """Ensure state.lock is never acquired while already held.

        state.lock is threading.Lock() (non-reentrant). Acquiring it
        twice in the same thread deadlocks immediately.
        """
        reentrant = [v for v in all_violations if "Re-entrant deadlock" in v]
        if reentrant:
            msg = f"Found {len(reentrant)} re-entrant lock deadlock(s):\n"
            msg += "\n".join(f"  {v}" for v in reentrant)
            pytest.fail(msg)
