"""
Cozy-Spark: Comparative Symbolic Execution for C to Ada SPARK Translation Verification

This framework performs dual symbolic execution of C and Ada SPARK binaries
to verify translation correctness using SMT-based equivalence checking.
"""

from .executor import DualExecutor
from .state_comparer import StateComparer
from .smt_solver import SMTSolver

__all__ = ['DualExecutor', 'StateComparer', 'SMTSolver']
__version__ = "0.1.0"
