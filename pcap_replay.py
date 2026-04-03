"""Backward-compat shim — real module lives in engines/pcap_replay.py"""
import importlib as _il, sys as _sys
_mod = _il.import_module("engines.pcap_replay")
_sys.modules[__name__] = _mod
