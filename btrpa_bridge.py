"""Backward-compat shim — real module lives in engines/btrpa_bridge.py"""
import importlib as _il, sys as _sys
_mod = _il.import_module("engines.btrpa_bridge")
_sys.modules[__name__] = _mod
