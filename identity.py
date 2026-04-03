"""Backward-compat shim — real module lives in engines/identity.py"""
import importlib as _il, sys as _sys
_mod = _il.import_module("engines.identity")
_sys.modules[__name__] = _mod
