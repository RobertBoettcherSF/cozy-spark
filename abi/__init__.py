"""
ABI Handling for Ada SPARK Binaries

This module provides utilities for handling SPARK-specific ABI challenges,
including memory layout extraction from DWARF debug data and calling convention
management.
"""

from .spark_abi import SPARKABIHandler
from .memory_layout import MemoryLayoutExtractor, TypeInfo

__all__ = ['SPARKABIHandler', 'MemoryLayoutExtractor', 'TypeInfo']
