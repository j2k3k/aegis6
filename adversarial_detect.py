"""Backward-compat shim — real module lives in engines/adversarial_detect.py"""
import importlib as _il, sys as _sys
_mod = _il.import_module("engines.adversarial_detect")
_sys.modules[__name__] = _mod
