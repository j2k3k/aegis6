"""Backward-compat shim — real module lives in engines/rsn_compare.py"""
import importlib as _il, sys as _sys
_mod = _il.import_module("engines.rsn_compare")
_sys.modules[__name__] = _mod
