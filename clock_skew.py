"""Backward-compat shim — real module lives in engines/clock_skew.py"""
import importlib as _il, sys as _sys
_mod = _il.import_module("engines.clock_skew")
_sys.modules[__name__] = _mod
