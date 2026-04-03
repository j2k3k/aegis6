"""Backward-compat shim — real module lives in engines/baseline.py"""
import importlib as _il, sys as _sys
_mod = _il.import_module("engines.baseline")
_sys.modules[__name__] = _mod
