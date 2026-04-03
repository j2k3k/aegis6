"""Backward-compat shim — real module lives in engines/autoencoder.py"""
import importlib as _il, sys as _sys
_mod = _il.import_module("engines.autoencoder")
_sys.modules[__name__] = _mod
