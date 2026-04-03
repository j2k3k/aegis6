"""Backward-compat shim — real module lives in engines/threshold_resolver.py"""
import importlib as _il, sys as _sys
_mod = _il.import_module("engines.threshold_resolver")
_sys.modules[__name__] = _mod
