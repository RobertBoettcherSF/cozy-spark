"""
Compiler Constraints for SPARK Binaries

Provides constraints and recommendations for compiling Ada SPARK code
to ensure compatibility with comparative symbolic execution.
"""

from .constraints import SPARKCompilerConstraints, OptimizationLevel

__all__ = ['SPARKCompilerConstraints', 'OptimizationLevel']
