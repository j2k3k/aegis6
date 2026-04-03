"""Backward-compat shim — real module lives in engines/alert_lifecycle.py"""
import importlib as _il, sys as _sys
_mod = _il.import_module("engines.alert_lifecycle")
_sys.modules[__name__] = _mod
