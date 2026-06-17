"""
Dual Executor Module

Manages the simultaneous symbolic execution of C and Ada SPARK binaries,
synchronizing their execution and collecting terminal states for comparison.
"""

from typing import Dict, List, Optional, Tuple, Callable, Any
from dataclasses import dataclass, field
import logging
from enum import Enum

import angr
from angr import Project, SimState
from angr.sim_manager import SimulationManager
from angr.exploration_techniques import ExplorationTechnique

from .state_comparer import StateComparer, ComparisonResult
from .smt_solver import SMTSolver

logger = logging.getLogger(__name__)


class ExecutionMode(Enum):
    """Execution mode for the dual executor."""
    STEP_BY_STEP = "step_by_step"  # Step both binaries in lockstep
    INDEPENDENT = "independent"    # Execute both independently, then compare
    SYNCHRONIZED = "synchronized"  # Synchronize at function boundaries


@dataclass
class ExecutionConfig:
    """Configuration for dual execution."""
    # Execution parameters
    max_steps: int = 10000
    timeout: int = 300
    memory_limit: int = 1024 * 1024 * 1024  # 1GB
    
    # Symbolic input configuration
    input_size: int = 8
    input_name: str = "input"
    
    # Execution mode
    mode: ExecutionMode = ExecutionMode.INDEPENDENT
    
    # Synchronization points (addresses)
    sync_points: List[int] = field(default_factory=list)
    
    # Exploration techniques
    exploration_techniques: List[ExplorationTechnique] = field(default_factory=list)
    
    # Whether to check memory equivalence
    check_memory: bool = True
    
    # Whether to check register equivalence
    check_registers: bool = True
    
    # Specific memory regions to check
    memory_regions: List[Tuple[int, int]] = field(default_factory=list)


@dataclass
class ExecutionResult:
    """Result of dual execution."""
    c_terminal_states: List[SimState]
    spark_terminal_states: List[SimState]
    comparison_results: List[ComparisonResult]
    errors: List[str]
    stats: Dict[str, Any]
    
    def __str__(self):
        lines = [
            f"ExecutionResult:",
            f"  C terminal states: {len(self.c_terminal_states)}",
            f"  SPARK terminal states: {len(self.spark_terminal_states)}",
            f"  Comparisons: {len(self.comparison_results)}",
            f"  Errors: {len(self.errors)}"
        ]
        
        # Summary of comparison results
        equiv = sum(1 for r in self.comparison_results if r.equivalence.value == "equivalent")
        diff = sum(1 for r in self.comparison_results if r.equivalence.value == "different")
        lines.append(f"  Equivalent: {equiv}, Different: {diff}")
        
        return "\n".join(lines)


class DualExecutor:
    """
    Manages dual symbolic execution of C and Ada SPARK binaries.
    
    This class loads both binaries, sets up symbolic execution with
    the same inputs, and manages the execution process to collect
    terminal states for comparison.
    """
    
    def __init__(
        self,
        c_binary_path: str,
        spark_binary_path: str,
        config: Optional[ExecutionConfig] = None
    ):
        """
        Initialize the dual executor.
        
        Args:
            c_binary_path: Path to the C binary
            spark_binary_path: Path to the Ada SPARK binary
            config: Optional execution configuration
        """
        self.c_binary_path = c_binary_path
        self.spark_binary_path = spark_binary_path
        self.config = config or ExecutionConfig()
        
        # Load projects
        self.c_project = None
        self.spark_project = None
        
        # State comparer
        self.state_comparer = StateComparer()
        
        # Load binaries
        self._load_binaries()
    
    def _load_binaries(self):
        """Load both binaries into angr projects."""
        logger.info(f"Loading C binary: {self.c_binary_path}")
        self.c_project = angr.Project(
            self.c_binary_path,
            auto_load_libs=False,
            load_options={'main_opts': {'base_addr': 0x400000}}
        )
        
        logger.info(f"Loading SPARK binary: {self.spark_binary_path}")
        self.spark_project = angr.Project(
            self.spark_binary_path,
            auto_load_libs=False,
            load_options={'main_opts': {'base_addr': 0x500000}}  # Different base to avoid conflicts
        )
        
        # Verify entry points
        logger.info(f"C entry point: 0x{self.c_project.entry:x}")
        logger.info(f"SPARK entry point: 0x{self.spark_project.entry:x}")
    
    def _create_symbolic_input(self) -> angr.SimSymbolicMemory:
        """Create a symbolic input for both binaries."""
        # Create a symbolic buffer for input
        input_buf = angr.sim_variables.SimSymbolicMemory(
            name=self.config.input_name,
            size=self.config.input_size
        )
        return input_buf
    
    def _setup_initial_state(
        self,
        project: Project,
        input_buf: angr.SimSymbolicMemory
    ) -> SimState:
        """
        Create an initial symbolic state for a binary.
        
        Args:
            project: angr project
            input_buf: Symbolic input buffer
            
        Returns:
            Initial simulation state
        """
        # Create initial state
        state = project.factory.blank_state(
            addr=project.entry,
            mode='symbolic'
        )
        
        # Add symbolic input to memory
        # For simplicity, we'll place it at a known address
        input_addr = 0x7fffffffe000  # Stack address for input
        state.memory.store(input_addr, input_buf)
        
        # Set up stack and registers for main function
        # This assumes a standard Linux x86_64 calling convention
        state.registers.rsp = input_addr - 8  # Stack pointer
        state.registers.rbp = input_addr - 8  # Base pointer
        
        # First argument (argc) = 1
        state.registers.rdi = 1
        # Second argument (argv) points to our input
        state.registers.rsi = input_addr
        
        # Enable symbolic execution
        state.options.add(angr.options.SYMBOLIC)
        state.options.add(angr.options.TRACK_MEMORY)
        state.options.add(angr.options.TRACK_REGISTERS)
        
        return state
    
    def _execute_binary(
        self,
        project: Project,
        initial_state: SimState
    ) -> List[SimState]:
        """
        Execute a single binary symbolically.
        
        Args:
            project: angr project
            initial_state: Initial simulation state
            
        Returns:
            List of terminal states
        """
        # Create simulation manager
        simgr = project.factory.simulation_manager(initial_state)
        
        # Add exploration techniques
        for tech in self.config.exploration_techniques:
            simgr.use_technique(tech)
        
        # Execute until completion or timeout
        try:
            simgr.run(
                until=lambda sm: len(sm.active) == 0 or len(sm.active) > self.config.max_steps
            )
        except Exception as e:
            logger.error(f"Execution error: {e}")
            return []
        
        # Return terminal states (deadended + ended)
        terminal_states = list(simgr.deadended) + list(simgr.ended)
        logger.info(f"Execution completed with {len(terminal_states)} terminal states")
        
        return terminal_states
    
    def execute_dual(self) -> ExecutionResult:
        """
        Execute both binaries with the same symbolic input.
        
        Returns:
            ExecutionResult containing terminal states and comparison results
        """
        errors = []
        
        try:
            # Create symbolic input
            input_buf = self._create_symbolic_input()
            
            # Set up initial states for both binaries
            c_initial_state = self._setup_initial_state(self.c_project, input_buf)
            spark_initial_state = self._setup_initial_state(self.spark_project, input_buf)
            
            # Execute both binaries
            logger.info("Starting C binary execution...")
            c_terminal_states = self._execute_binary(self.c_project, c_initial_state)
            
            logger.info("Starting SPARK binary execution...")
            spark_terminal_states = self._execute_binary(self.spark_project, spark_initial_state)
            
            # Compare terminal states
            logger.info("Comparing terminal states...")
            comparison_results = self.state_comparer.compare_state_sets(
                c_terminal_states,
                spark_terminal_states,
                check_memory=self.config.check_memory,
                check_registers=self.config.check_registers,
                memory_regions=self.config.memory_regions
            )
            
            # Build result
            result = ExecutionResult(
                c_terminal_states=c_terminal_states,
                spark_terminal_states=spark_terminal_states,
                comparison_results=comparison_results,
                errors=errors,
                stats={
                    'c_states': len(c_terminal_states),
                    'spark_states': len(spark_terminal_states),
                    'comparisons': len(comparison_results)
                }
            )
            
            return result
            
        except Exception as e:
            logger.error(f"Dual execution failed: {e}")
            errors.append(str(e))
            return ExecutionResult(
                c_terminal_states=[],
                spark_terminal_states=[],
                comparison_results=[],
                errors=errors,
                stats={}
            )
    
    def execute_step_by_step(
        self,
        max_steps: int = 100
    ) -> ExecutionResult:
        """
        Execute both binaries step-by-step in lockstep.
        
        This method steps through both binaries simultaneously,
        comparing states at each step.
        
        Args:
            max_steps: Maximum number of steps to execute
            
        Returns:
            ExecutionResult with intermediate comparison results
        """
        errors = []
        comparison_results = []
        
        try:
            # Create symbolic input
            input_buf = self._create_symbolic_input()
            
            # Set up initial states
            c_state = self._setup_initial_state(self.c_project, input_buf)
            spark_state = self._setup_initial_state(self.spark_project, input_buf)
            
            # Create simulation managers
            c_simgr = self.c_project.factory.simulation_manager(c_state)
            spark_simgr = self.spark_project.factory.simulation_manager(spark_state)
            
            # Step both binaries in lockstep
            for step in range(max_steps):
                # Check if we have active states
                if len(c_simgr.active) == 0 or len(spark_simgr.active) == 0:
                    logger.info(f"Execution completed at step {step}")
                    break
                
                # Get current states
                c_current = c_simgr.active[0]
                spark_current = spark_simgr.active[0]
                
                # Compare current states
                if step % 10 == 0:  # Compare every 10 steps to reduce overhead
                    result = self.state_comparer.compare_states(
                        c_current, spark_current,
                        check_memory=self.config.check_memory,
                        check_registers=self.config.check_registers
                    )
                    comparison_results.append(result)
                    
                    logger.info(f"Step {step}: {result}")
                
                # Step both binaries
                c_simgr.step()
                spark_simgr.step()
            
            # Get terminal states
            c_terminal = list(c_simgr.deadended) + list(c_simgr.ended)
            spark_terminal = list(spark_simgr.deadended) + list(spark_simgr.ended)
            
            # Final comparison
            final_results = self.state_comparer.compare_state_sets(
                c_terminal, spark_terminal
            )
            comparison_results.extend(final_results)
            
            return ExecutionResult(
                c_terminal_states=c_terminal,
                spark_terminal_states=spark_terminal,
                comparison_results=comparison_results,
                errors=errors,
                stats={'steps': step + 1}
            )
            
        except Exception as e:
            logger.error(f"Step-by-step execution failed: {e}")
            errors.append(str(e))
            return ExecutionResult(
                c_terminal_states=[],
                spark_terminal_states=[],
                comparison_results=[],
                errors=errors,
                stats={}
            )
    
    def execute_synchronized(
        self,
        sync_points: List[int]
    ) -> ExecutionResult:
        """
        Execute both binaries with synchronization at specified points.
        
        Args:
            sync_points: List of addresses where to synchronize and compare
            
        Returns:
            ExecutionResult with comparison results at sync points
        """
        # This would implement synchronization at function boundaries
        # For now, fall back to independent execution
        return self.execute_dual()
    
    def get_counterexamples(self) -> List:
        """Get all counterexamples found during execution."""
        return self.state_comparer.get_counterexamples()
    
    def get_summary(self) -> Dict:
        """Get a summary of the execution and comparison results."""
        return {
            **self.state_comparer.get_summary(),
            'c_binary': self.c_binary_path,
            'spark_binary': self.spark_binary_path
        }
