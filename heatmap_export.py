"""Backward-compat shim — real module lives in engines/heatmap_export.py"""
import importlib as _il, sys as _sys
_mod = _il.import_module("engines.heatmap_export")
_sys.modules[__name__] = _mod
