"""Backward-compat shim — real module lives in engines/cross_protocol.py"""
import importlib as _il, sys as _sys
_mod = _il.import_module("engines.cross_protocol")
_sys.modules[__name__] = _mod
