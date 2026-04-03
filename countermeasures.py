"""Backward-compat shim — real module lives in engines/countermeasures.py"""
import importlib as _il, sys as _sys
_mod = _il.import_module("engines.countermeasures")
_sys.modules[__name__] = _mod
