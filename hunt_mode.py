"""Backward-compat shim — real module lives in engines/hunt_mode.py"""
import importlib as _il, sys as _sys
_mod = _il.import_module("engines.hunt_mode")
_sys.modules[__name__] = _mod
