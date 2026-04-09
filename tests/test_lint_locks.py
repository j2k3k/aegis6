"""Tests for tools/lint_locks.py — lock docstring linter."""

import os
import tempfile
import pytest

from tools.lint_locks import check_file, _has_lock_usage, _has_locks_doc


class TestHasLockUsage:
    def test_detects_state_lock(self):
        lines = ["    with state.lock:", "        x = 1"]
        assert _has_lock_usage(lines, 0, 2) is True

    def test_detects_state_lock_read(self):
        lines = ["    with state.lock.read():", "        x = 1"]
        assert _has_lock_usage(lines, 0, 2) is True

    def test_no_lock_usage(self):
        lines = ["    x = 1", "    return x"]
        assert _has_lock_usage(lines, 0, 2) is False

    def test_partial_match_ignored(self):
        lines = ["    my_state_locker = 1"]
        # "state.lock" not present as a word boundary
        assert _has_lock_usage(lines, 0, 1) is False


class TestCheckFile:
    def _write_temp(self, code):
        fd, path = tempfile.mkstemp(suffix=".py")
        with os.fdopen(fd, 'w') as f:
            f.write(code)
        return path

    def test_clean_function_no_violations(self, tmp_path):
        code = '''
def clean_function():
    """Does not use locks."""
    return 42
'''
        path = self._write_temp(code)
        try:
            violations = check_file(path)
            assert violations == []
        finally:
            os.unlink(path)

    def test_documented_lock_no_violation(self, tmp_path):
        code = '''
from state import state

def my_func():
    """Do something.

    LOCKS: Acquires state.lock (writes device_history).
    """
    with state.lock:
        state.device_history["x"] = 1
'''
        path = self._write_temp(code)
        try:
            violations = check_file(path)
            assert violations == []
        finally:
            os.unlink(path)

    def test_undocumented_lock_violation(self, tmp_path):
        code = '''
from state import state

def bad_func():
    """No lock docs here."""
    with state.lock:
        state.device_history["x"] = 1
'''
        path = self._write_temp(code)
        try:
            violations = check_file(path)
            assert len(violations) == 1
            lineno, fname = violations[0]
            assert fname == "bad_func"
        finally:
            os.unlink(path)

    def test_no_docstring_at_all_violation(self, tmp_path):
        code = '''
from state import state

def no_doc():
    with state.lock:
        pass
'''
        path = self._write_temp(code)
        try:
            violations = check_file(path)
            assert len(violations) == 1
            assert violations[0][1] == "no_doc"
        finally:
            os.unlink(path)

    def test_syntax_error_returns_empty(self, tmp_path):
        code = "def broken(:\n    pass\n"
        path = self._write_temp(code)
        try:
            violations = check_file(path)
            assert violations == []
        finally:
            os.unlink(path)
