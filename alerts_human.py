"""Backward-compat shim — real module lives in engines/alerts_human.py"""
import importlib as _il, sys as _sys
_mod = _il.import_module("engines.alerts_human")
_sys.modules[__name__] = _mod
