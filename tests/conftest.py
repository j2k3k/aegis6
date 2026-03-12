"""
Aegis-6 Test Configuration
Ensures project root is on sys.path for all tests.
"""
import sys
import os

# Add project root to path so tests can import aegis6 modules
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
