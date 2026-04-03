"""Backward-compat shim — real module lives in engines/antenna_profile.py"""
import importlib as _il, sys as _sys
_mod = _il.import_module("engines.antenna_profile")
_sys.modules[__name__] = _mod
