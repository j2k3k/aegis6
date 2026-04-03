"""Backward-compat shim — real module lives in engines/probe_intel.py"""
import importlib as _il, sys as _sys
_mod = _il.import_module("engines.probe_intel")
_sys.modules[__name__] = _mod
