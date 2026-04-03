"""Backward-compat shim — real module lives in engines/alert_dedup.py"""
import importlib as _il, sys as _sys
_mod = _il.import_module("engines.alert_dedup")
_sys.modules[__name__] = _mod
