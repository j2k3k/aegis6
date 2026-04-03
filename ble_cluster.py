"""Backward-compat shim — real module lives in engines/ble_cluster.py"""
import importlib as _il, sys as _sys
_mod = _il.import_module("engines.ble_cluster")
_sys.modules[__name__] = _mod
