"""
State Comparer Module

Handles comparison of terminal states from dual execution,
determining compatibility and equivalence.
"""

from typing import Dict, List, Optional, Tuple, Set
from dataclasses import dataclass, field
import logging
from enum import Enum

from angr import SimState

from .smt_solver import SMTSolver, EquivalenceResult, Counterexample

logger = logging.getLogger(__name__)


class StateStatus(Enum):
    """Status of a state in the comparison process."""
    ACTIVE = "active"
    TERMINATED = "terminated"
    ERROR = "error"
    TIMEOUT = "timeout"


@dataclass
class StatePair:
    """A pair of states from C and SPARK execution."""
    c_state: Optional[SimState]
    spark_state: Optional[SimState]
    status: StateStatus = StateStatus.ACTIVE
    depth: int = 0
    
    def is_complete(self) -> bool:
        """Check if both states have terminated."""
        return (self.c_state is None or self.c_state.history.jumpkind == 'Ijk_Ret') and \
               (self.spark_state is None or self.spark_state.history.jumpkind == 'Ijk_Ret')
    
    def is_error(self) -> bool:
        """Check if either state has errored."""
        return self.status == StateStatus.ERROR


@dataclass
class ComparisonResult:
    """Result of comparing a pair of states."""
    state_pair: StatePair
    equivalence: EquivalenceResult
    counterexample: Optional[Counterexample] = None
    compatible: bool = False
    memory_differences: int = 0
    register_differences: int = 0
    
    def __str__(self):
        status = "EQUIVALENT" if self.equivalence == EquivalenceResult.EQUIVALENT else \
                 "DIFFERENT" if self.equivalence == EquivalenceResult.DIFFERENT else \
                 "UNKNOWN"
        
        lines = [f"ComparisonResult: {status}"]
        lines.append(f"  Compatible: {self.compatible}")
        lines.append(f"  Memory diffs: {self.memory_differences}")
        lines.append(f"  Register diffs: {self.register_differences}")
        
        if self.counterexample:
            lines.append(f"  Counterexample: {self.counterexample}")
        
        return "\n".join(lines)


class StateComparer:
    """
    Compares pairs of terminal states from C and SPARK execution.
    
    This class manages the comparison process, determining if states
    are compatible and if their outputs are equivalent.
    """
    
    def __init__(self, smt_solver: Optional[SMTSolver] = None):
        """
        Initialize the state comparer.
        
        Args:
            smt_solver: Optional SMT solver instance
        """
        self.smt_solver = smt_solver or SMTSolver()
        self.comparison_results: List[ComparisonResult] = []
        self.stats = {
            'total_comparisons': 0,
            'equivalent': 0,
            'different': 0,
            'incompatible': 0,
            'unknown': 0
        }
    
    def compare_states(
        self,
        c_state: SimState,
        spark_state: SimState,
        check_memory: bool = True,
        check_registers: bool = True,
        memory_regions: Optional[List[Tuple[int, int]]] = None
    ) -> ComparisonResult:
        """
        Compare a pair of states from C and SPARK execution.
        
        Args:
            c_state: Terminal state from C binary execution
            spark_state: Terminal state from SPARK binary execution
            check_memory: Whether to check memory equivalence
            check_registers: Whether to check register equivalence
            memory_regions: Specific memory regions to check
            
        Returns:
            ComparisonResult with equivalence status and counterexample
        """
        self.stats['total_comparisons'] += 1
        
        state_pair = StatePair(c_state, spark_state)
        
        # First check if states are compatible
        compatible = self.smt_solver.check_state_compatibility(c_state, spark_state)
        
        if not compatible:
            # States have no overlapping inputs
            self.stats['incompatible'] += 1
            return ComparisonResult(
                state_pair=state_pair,
                equivalence=EquivalenceResult.EQUIVALENT,  # No overlap means vacuously equivalent
                compatible=False
            )
        
        # Check equivalence
        equivalence, counterexample = self.smt_solver.check_equivalence(
            c_state, 
            spark_state,
            check_memory=check_memory,
            check_registers=check_registers,
            memory_regions=memory_regions
        )
        
        # Count differences
        memory_differences = len(counterexample.memory_diff) if counterexample else 0
        register_differences = len([k for k in counterexample.c_output.keys() 
                                    if k in counterexample.spark_output and 
                                    counterexample.c_output[k] != counterexample.spark_output[k]]) if counterexample else 0
        
        # Update stats
        if equivalence == EquivalenceResult.EQUIVALENT:
            self.stats['equivalent'] += 1
        elif equivalence == EquivalenceResult.DIFFERENT:
            self.stats['different'] += 1
        else:
            self.stats['unknown'] += 1
        
        result = ComparisonResult(
            state_pair=state_pair,
            equivalence=equivalence,
            counterexample=counterexample,
            compatible=compatible,
            memory_differences=memory_differences,
            register_differences=register_differences
        )
        
        self.comparison_results.append(result)
        return result
    
    def compare_state_sets(
        self,
        c_states: List[SimState],
        spark_states: List[SimState],
        **kwargs
    ) -> List[ComparisonResult]:
        """
        Compare sets of states from both binaries.
        
        This performs a pairwise comparison between all compatible state pairs.
        
        Args:
            c_states: List of terminal states from C binary
            spark_states: List of terminal states from SPARK binary
            **kwargs: Additional arguments passed to compare_states
            
        Returns:
            List of ComparisonResult for each compatible pair
        """
        results = []
        
        for c_state in c_states:
            for spark_state in spark_states:
                # Quick compatibility check first
                if self.smt_solver.check_state_compatibility(c_state, spark_state):
                    result = self.compare_states(c_state, spark_state, **kwargs)
                    results.append(result)
        
        return results
    
    def get_summary(self) -> Dict:
        """Get a summary of all comparisons performed."""
        return {
            **self.stats,
            'comparison_results': len(self.comparison_results),
            'counterexamples_found': sum(1 for r in self.comparison_results 
                                        if r.counterexample is not None)
        }
    
    def get_counterexamples(self) -> List[Counterexample]:
        """Get all counterexamples found during comparisons."""
        return [r.counterexample for r in self.comparison_results 
                if r.counterexample is not None]
    
    def find_minimal_counterexample(
        self,
        c_states: List[SimState],
        spark_states: List[SimState],
        **kwargs
    ) -> Optional[Counterexample]:
        """
        Find a minimal counterexample by checking state pairs in order.
        
        Returns the first counterexample found, which is likely to be
        the simplest/smallest one.
        
        Args:
            c_states: List of terminal states from C binary
            spark_states: List of terminal states from SPARK binary
            **kwargs: Additional arguments passed to compare_states
            
        Returns:
            First counterexample found, or None if all states are equivalent
        """
        for c_state in c_states:
            for spark_state in spark_states:
                result = self.compare_states(c_state, spark_state, **kwargs)
                if result.counterexample is not None:
                    return result.counterexample
        return None
