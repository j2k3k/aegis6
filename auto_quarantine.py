"""Backward-compat shim — real module lives in engines/auto_quarantine.py"""
import importlib as _il, sys as _sys
_mod = _il.import_module("engines.auto_quarantine")
_sys.modules[__name__] = _mod
