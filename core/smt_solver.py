"""
SMT Solver Module for Equivalence Checking

Uses Z3 to check equivalence between C and SPARK states,
with unsat core optimization for efficient counterexample generation.
"""

from typing import Dict, List, Optional, Tuple, Any
from dataclasses import dataclass
import logging
from enum import Enum

import claripy
from z3 import Solver, sat, unsat, BoolRef, BitVecRef, BitVecNumRef

logger = logging.getLogger(__name__)


class EquivalenceResult(Enum):
    """Result of equivalence checking between two states."""
    EQUIVALENT = "equivalent"
    DIFFERENT = "different"
    UNKNOWN = "unknown"
    ERROR = "error"


@dataclass
class Counterexample:
    """Concrete input values that demonstrate a difference."""
    input_values: Dict[str, int]  # Symbolic variable name -> concrete value
    c_output: Dict[str, int]      # C binary outputs
    spark_output: Dict[str, int]  # SPARK binary outputs
    memory_diff: Dict[int, Tuple[int, int]]  # Address -> (c_value, spark_value)
    
    def __str__(self):
        lines = ["Counterexample:"]
        lines.append(f"  Inputs: {self.input_values}")
        lines.append(f"  C Output: {self.c_output}")
        lines.append(f"  SPARK Output: {self.spark_output}")
        if self.memory_diff:
            lines.append(f"  Memory Differences: {len(self.memory_diff)} locations")
            for addr, (c_val, spark_val) in list(self.memory_diff.items())[:5]:
                lines.append(f"    0x{addr:x}: C={c_val}, SPARK={spark_val}")
        return "\n".join(lines)


class SMTSolver:
    """
    SMT-based equivalence checker using Z3 with unsat core optimization.
    
    This solver checks if two symbolic states (from C and SPARK binaries)
    produce equivalent memory and return values for all possible inputs.
    """
    
    def __init__(self, use_unsat_core: bool = True, timeout: int = 30000):
        """
        Initialize the SMT solver.
        
        Args:
            use_unsat_core: Whether to use unsat core optimization
            timeout: Timeout in milliseconds for each solve attempt
        """
        self.use_unsat_core = use_unsat_core
        self.timeout = timeout
        self._solver = None
        
    def _create_solver(self) -> Solver:
        """Create a fresh Z3 solver with appropriate settings."""
        s = Solver()
        s.set(timeout=self.timeout)
        # Enable unsat core generation
        s.set(unsat_core=True)
        return s
    
    def _convert_claripy_to_z3(self, expr: claripy.ast.Base) -> Any:
        """
        Convert a claripy expression to a Z3 expression.
        
        Note: This is a simplified conversion. In production, you'd want
        a more comprehensive conversion that handles all claripy operations.
        """
        import z3
        
        if isinstance(expr, claripy.ast.BV):
            # Base symbolic variable
            return z3.BitVec(expr._name, expr.size())
        elif isinstance(expr, claripy.ast.Constant):
            return z3.BitVecVal(expr.args[0], expr.size())
        elif isinstance(expr, claripy.ast.Op):
            # Handle common operations
            op_map = {
                'Add': lambda a, b: a + b,
                'Sub': lambda a, b: a - b,
                'Mul': lambda a, b: a * b,
                'Div': lambda a, b: a / b,
                'And': lambda a, b: a & b,
                'Or': lambda a, b: a | b,
                'Xor': lambda a, b: a ^ b,
                'Shl': lambda a, b: a << b,
                'Shr': lambda a, b: a >> b,
                'Eq': lambda a, b: a == b,
                'Ne': lambda a, b: a != b,
                'Lt': lambda a, b: a < b,
                'Le': lambda a, b: a <= b,
                'Gt': lambda a, b: a > b,
                'Ge': lambda a, b: a >= b,
            }
            
            if expr.op in op_map:
                a = self._convert_claripy_to_z3(expr.args[0])
                b = self._convert_claripy_to_z3(expr.args[1])
                return op_map[expr.op](a, b)
            else:
                logger.warning(f"Unsupported claripy operation: {expr.op}")
                # Fallback: create a fresh symbolic variable
                return z3.BitVec(f"unknown_{id(expr)}", 64)
        else:
            logger.warning(f"Unsupported claripy type: {type(expr)}")
            return z3.BitVec(f"unknown_{id(expr)}", 64)
    
    def _extract_constraints(self, state) -> List[BoolRef]:
        """
        Extract constraints from an angr state as Z3 expressions.
        
        Args:
            state: angr simulation state
            
        Returns:
            List of Z3 boolean constraints
        """
        constraints = []
        
        # Get all path constraints
        for constraint in state.solver.constraints:
            try:
                z3_constraint = self._convert_claripy_to_z3(constraint)
                if isinstance(z3_constraint, BoolRef):
                    constraints.append(z3_constraint)
            except Exception as e:
                logger.debug(f"Failed to convert constraint: {e}")
                continue
        
        return constraints
    
    def _get_memory_constraints(
        self, 
        c_state, 
        spark_state,
        memory_regions: Optional[List[Tuple[int, int]]] = None
    ) -> Tuple[List[BoolRef], Dict[int, Tuple[BitVecRef, BitVecRef]]]:
        """
        Generate constraints for memory equivalence checking.
        
        Args:
            c_state: angr state from C binary
            spark_state: angr state from SPARK binary
            memory_regions: Optional list of (start, end) address ranges to check
            
        Returns:
            Tuple of (constraints, memory_location_pairs)
            where memory_location_pairs maps addresses to (c_value, spark_value)
        """
        import z3
        
        constraints = []
        memory_pairs = {}
        
        # If no specific regions, check all written memory
        if memory_regions is None:
            # Get all memory writes from both states
            c_writes = set(c_state.memory.writes.keys())
            spark_writes = set(spark_state.memory.writes.keys())
            addresses = c_writes | spark_writes
        else:
            # Check specified regions
            addresses = set()
            for start, end in memory_regions:
                addresses.update(range(start, end, 8))  # 8-byte alignment
        
        for addr in addresses:
            try:
                # Read 8 bytes (64 bits) from each state
                c_bytes = c_state.memory.load(addr, 8)
                spark_bytes = spark_state.memory.load(addr, 8)
                
                # Convert to Z3
                c_val = self._convert_claripy_to_z3(c_bytes)
                spark_val = self._convert_claripy_to_z3(spark_bytes)
                
                if isinstance(c_val, BitVecRef) and isinstance(spark_val, BitVecRef):
                    memory_pairs[addr] = (c_val, spark_val)
                    # Add equivalence constraint
                    constraints.append(c_val == spark_val)
            except Exception as e:
                logger.debug(f"Failed to read memory at 0x{addr:x}: {e}")
                continue
        
        return constraints, memory_pairs
    
    def _get_register_constraints(
        self, 
        c_state, 
        spark_state,
        registers: List[str]
    ) -> Tuple[List[BoolRef], Dict[str, Tuple[BitVecRef, BitVecRef]]]:
        """
        Generate constraints for register equivalence checking.
        
        Args:
            c_state: angr state from C binary
            spark_state: angr state from SPARK binary
            registers: List of register names to compare
            
        Returns:
            Tuple of (constraints, register_pairs)
        """
        constraints = []
        register_pairs = {}
        
        for reg in registers:
            try:
                c_val = c_state.registers.load(reg)
                spark_val = spark_state.registers.load(reg)
                
                c_z3 = self._convert_claripy_to_z3(c_val)
                spark_z3 = self._convert_claripy_to_z3(spark_val)
                
                if isinstance(c_z3, BitVecRef) and isinstance(spark_z3, BitVecRef):
                    register_pairs[reg] = (c_z3, spark_z3)
                    constraints.append(c_z3 == spark_z3)
            except Exception as e:
                logger.debug(f"Failed to read register {reg}: {e}")
                continue
        
        return constraints, register_pairs
    
    def check_equivalence(
        self,
        c_state,
        spark_state,
        check_memory: bool = True,
        check_registers: bool = True,
        memory_regions: Optional[List[Tuple[int, int]]] = None,
        registers: Optional[List[str]] = None
    ) -> Tuple[EquivalenceResult, Optional[Counterexample]]:
        """
        Check if two states are equivalent.
        
        Args:
            c_state: angr state from C binary
            spark_state: angr state from SPARK binary
            check_memory: Whether to check memory equivalence
            check_registers: Whether to check register equivalence
            memory_regions: Specific memory regions to check
            registers: Specific registers to check
            
        Returns:
            Tuple of (result, counterexample)
            If result is DIFFERENT, counterexample contains concrete values
        """
        import z3
        
        self._solver = self._create_solver()
        
        # Collect all constraints
        all_constraints = []
        memory_pairs = {}
        register_pairs = {}
        
        # Add path constraints from both states
        c_constraints = self._extract_constraints(c_state)
        spark_constraints = self._extract_constraints(spark_state)
        all_constraints.extend(c_constraints)
        all_constraints.extend(spark_constraints)
        
        # Add memory equivalence constraints
        if check_memory:
            mem_constraints, memory_pairs = self._get_memory_constraints(
                c_state, spark_state, memory_regions
            )
            all_constraints.extend(mem_constraints)
        
        # Add register equivalence constraints
        if check_registers:
            regs_to_check = registers or ['rax', 'rbx', 'rcx', 'rdx', 'rsi', 'rdi', 'rsp', 'rbp']
            reg_constraints, register_pairs = self._get_register_constraints(
                c_state, spark_state, regs_to_check
            )
            all_constraints.extend(reg_constraints)
        
        # Add all constraints to solver
        for constraint in all_constraints:
            self._solver.add(constraint)
        
        # Check satisfiability
        result = self._solver.check()
        
        if result == sat:
            # States are compatible but outputs may differ
            # This means there exists an input where both paths are taken
            # but the outputs are not equivalent
            
            # Try to find a counterexample
            model = self._solver.model()
            counterexample = self._build_counterexample(
                model, c_state, spark_state, memory_pairs, register_pairs
            )
            return EquivalenceResult.DIFFERENT, counterexample
            
        elif result == unsat:
            # No input satisfies both path constraints with equivalent outputs
            # This means the states are either:
            # 1. Truly equivalent (paths are the same, outputs are the same)
            # 2. Incompatible (no overlapping inputs)
            
            # Check if the path constraints alone are compatible
            path_only_solver = self._create_solver()
            for constraint in c_constraints + spark_constraints:
                path_only_solver.add(constraint)
            
            path_result = path_only_solver.check()
            if path_result == unsat:
                # Paths don't overlap - states are incompatible
                return EquivalenceResult.EQUIVALENT, None
            else:
                # Paths overlap but outputs differ - truly different
                # Use unsat core to find which constraints are causing the issue
                if self.use_unsat_core:
                    core = self._solver.unsat_core()
                    logger.debug(f"Unsat core size: {len(core)}")
                return EquivalenceResult.DIFFERENT, None
                
        else:
            return EquivalenceResult.UNKNOWN, None
    
    def _build_counterexample(
        self,
        model,
        c_state,
        spark_state,
        memory_pairs: Dict[int, Tuple[BitVecRef, BitVecRef]],
        register_pairs: Dict[str, Tuple[BitVecRef, BitVecRef]]
    ) -> Counterexample:
        """Build a concrete counterexample from a satisfying model."""
        import z3
        
        input_values = {}
        c_output = {}
        spark_output = {}
        memory_diff = {}
        
        # Extract input values (symbolic variables from both states)
        for var_name in model.decls():
            if var_name.startswith('unknown_'):
                continue
            try:
                val = model[var_name]
                if isinstance(val, BitVecNumRef):
                    input_values[var_name] = val.as_long()
            except:
                continue
        
        # Check memory differences
        for addr, (c_val, spark_val) in memory_pairs.items():
            try:
                c_concrete = model.eval(c_val, model_completion=True)
                spark_concrete = model.eval(spark_val, model_completion=True)
                
                if isinstance(c_concrete, BitVecNumRef) and isinstance(spark_concrete, BitVecNumRef):
                    c_int = c_concrete.as_long()
                    spark_int = spark_concrete.as_long()
                    
                    if c_int != spark_int:
                        memory_diff[addr] = (c_int, spark_int)
            except Exception as e:
                logger.debug(f"Failed to evaluate memory at 0x{addr:x}: {e}")
        
        # Check register differences
        for reg, (c_val, spark_val) in register_pairs.items():
            try:
                c_concrete = model.eval(c_val, model_completion=True)
                spark_concrete = model.eval(spark_val, model_completion=True)
                
                if isinstance(c_concrete, BitVecNumRef):
                    c_output[reg] = c_concrete.as_long()
                if isinstance(spark_concrete, BitVecNumRef):
                    spark_output[reg] = spark_concrete.as_long()
            except Exception as e:
                logger.debug(f"Failed to evaluate register {reg}: {e}")
        
        return Counterexample(
            input_values=input_values,
            c_output=c_output,
            spark_output=spark_output,
            memory_diff=memory_diff
        )
    
    def check_state_compatibility(
        self, 
        c_state, 
        spark_state
    ) -> bool:
        """
        Check if two states have compatible path constraints.
        
        Two states are compatible if there exists an input that
        satisfies both sets of path constraints.
        
        Args:
            c_state: angr state from C binary
            spark_state: angr state from SPARK binary
            
        Returns:
            True if states are compatible, False otherwise
        """
        import z3
        
        solver = self._create_solver()
        
        # Add path constraints from both states
        c_constraints = self._extract_constraints(c_state)
        spark_constraints = self._extract_constraints(spark_state)
        
        for constraint in c_constraints + spark_constraints:
            solver.add(constraint)
        
        result = solver.check()
        return result == sat
