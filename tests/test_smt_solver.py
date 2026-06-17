"""
Tests for the SMT solver module.
"""

import unittest
from unittest.mock import Mock, MagicMock
from dataclasses import dataclass

from core.smt_solver import SMTSolver, EquivalenceResult, Counterexample


class TestSMTSolver(unittest.TestCase):
    """Test cases for the SMTSolver class."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.solver = SMTSolver(use_unsat_core=True, timeout=1000)
    
    def test_initialization(self):
        """Test solver initialization."""
        self.assertTrue(self.solver.use_unsat_core)
        self.assertEqual(self.solver.timeout, 1000)
    
    def test_create_solver(self):
        """Test solver creation."""
        solver = self.solver._create_solver()
        self.assertIsNotNone(solver)
    
    def test_counterexample_str(self):
        """Test Counterexample string representation."""
        ce = Counterexample(
            input_values={'x': 1, 'y': 2},
            c_output={'rax': 3},
            spark_output={'rax': 4},
            memory_diff={0x1000: (10, 20)}
        )
        result = str(ce)
        self.assertIn("Counterexample:", result)
        self.assertIn("Inputs:", result)
        self.assertIn("C Output:", result)
        self.assertIn("SPARK Output:", result)
        self.assertIn("Memory Differences:", result)


class TestEquivalenceResult(unittest.TestCase):
    """Test cases for EquivalenceResult enum."""
    
    def test_enum_values(self):
        """Test enum values."""
        self.assertEqual(EquivalenceResult.EQUIVALENT.value, "equivalent")
        self.assertEqual(EquivalenceResult.DIFFERENT.value, "different")
        self.assertEqual(EquivalenceResult.UNKNOWN.value, "unknown")
        self.assertEqual(EquivalenceResult.ERROR.value, "error")


if __name__ == '__main__':
    unittest.main()
