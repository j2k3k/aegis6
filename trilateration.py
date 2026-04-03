"""Backward-compat shim — real module lives in engines/trilateration.py"""
import importlib as _il, sys as _sys
_mod = _il.import_module("engines.trilateration")
_sys.modules[__name__] = _mod
