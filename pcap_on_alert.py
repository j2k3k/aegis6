"""Backward-compat shim — real module lives in engines/pcap_on_alert.py"""
import importlib as _il, sys as _sys
_mod = _il.import_module("engines.pcap_on_alert")
_sys.modules[__name__] = _mod
