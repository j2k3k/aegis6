"""Backward-compat shim — real module lives in engines/risk_scoring.py"""
import importlib as _il, sys as _sys
_mod = _il.import_module("engines.risk_scoring")
_sys.modules[__name__] = _mod
