"""Backward-compat shim — real module lives in engines/zone_engine.py"""
import importlib as _il, sys as _sys
_mod = _il.import_module("engines.zone_engine")
_sys.modules[__name__] = _mod
