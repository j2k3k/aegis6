"""Backward-compat shim — real module lives in engines/channel_scheduler.py"""
import importlib as _il, sys as _sys
_mod = _il.import_module("engines.channel_scheduler")
_sys.modules[__name__] = _mod
