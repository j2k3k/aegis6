#!/usr/bin/env python3
"""Lint: ensure functions that acquire state.lock have a LOCKS: docstring annotation.

Usage:
    python tools/lint_locks.py                  # check all .py files
    python tools/lint_locks.py path/to/file.py  # check specific file
    python tools/lint_locks.py --fix            # show which functions need annotations

Exit code 0 = clean, 1 = violations found.
Ignores test files and __pycache__.
"""

import ast
import sys
import os
import re
from typing import Any

LOCK_PATTERN = re.compile(r'\bstate\.lock\b')
LOCKS_DOC_PATTERN = re.compile(r'LOCKS:')
SKIP_DIRS = {'__pycache__', '.git', 'node_modules', 'venv', '.venv'}
SKIP_PREFIXES = ('test_', 'conftest')


def _has_lock_usage(source_lines, start, end):
    """Check if any line in range contains state.lock usage."""
    for line in source_lines[start:end]:
        if LOCK_PATTERN.search(line):
            return True
    return False


def _has_locks_doc(node):
    """Check if a function's docstring contains LOCKS: annotation."""
    docstring = ast.get_docstring(node)
    if docstring and LOCKS_DOC_PATTERN.search(docstring):
        return True
    return False


def check_file(filepath):
    """Check a single file for undocumented lock acquisitions. Returns list of violations."""
    violations: list[Any] = []
    try:
        with open(filepath, 'r') as f:
            source = f.read()
            source_lines = source.splitlines()
        tree = ast.parse(source, filename=filepath)
    except (SyntaxError, UnicodeDecodeError):
        return violations

    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue

        # Determine function body line range
        start_line = node.lineno - 1  # 0-indexed
        end_line = node.end_lineno if hasattr(node, 'end_lineno') and node.end_lineno else start_line + 50

        if _has_lock_usage(source_lines, start_line, end_line):
            if not _has_locks_doc(node):
                violations.append((node.lineno, node.name))

    return violations


def main():
    fix_mode = '--fix' in sys.argv
    targets = [a for a in sys.argv[1:] if not a.startswith('--')]

    if not targets:
        # Scan project root
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        targets = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for fn in filenames:
                if fn.endswith('.py') and not fn.startswith(SKIP_PREFIXES):
                    targets.append(os.path.join(dirpath, fn))

    all_violations = []
    for filepath in sorted(targets):
        violations = check_file(filepath)
        for lineno, fname in violations:
            rel = os.path.relpath(filepath)
            all_violations.append((rel, lineno, fname))
            if fix_mode:
                print(f"  {rel}:{lineno} — {fname}() acquires state.lock but has no LOCKS: docstring")
            else:
                print(f"{rel}:{lineno}: {fname}() missing LOCKS: docstring annotation")

    if all_violations:
        print(f"\n{len(all_violations)} function(s) acquire state.lock without LOCKS: docstring.")
        return 1
    else:
        print("All lock-acquiring functions have LOCKS: docstring annotations.")
        return 0


if __name__ == '__main__':
    sys.exit(main())
