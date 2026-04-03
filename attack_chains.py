"""Backward-compat shim — real module lives in engines/attack_chains.py"""
import importlib as _il, sys as _sys
_mod = _il.import_module("engines.attack_chains")
_sys.modules[__name__] = _mod
