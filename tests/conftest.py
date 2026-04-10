"""
Pytest configuration for upstream-snort-core tests
"""
import sys
import os

# Add parent directory to path so tests can import detection module
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
