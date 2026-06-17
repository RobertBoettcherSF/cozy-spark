# Cozy-Spark Architecture Documentation

This document provides a detailed overview of the Cozy-Spark framework architecture, design decisions, and implementation details.

## 🎯 Overview

Cozy-Spark implements **comparative symbolic execution** for verifying C to Ada SPARK translations. The framework simultaneously executes both the original C binary and the translated SPARK binary with the same symbolic inputs, then compares their terminal states to detect semantic differences.

## 🏗️ High-Level Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                        Cozy-Spark Framework                      │
├─────────────────────────────────────────────────────────────┤
│                                                                  │
│  ┌──────────────┐    ┌──────────────┐    ┌──────────────┐   │
│  │   C Binary   │    │ SPARK Binary │    │   Analysis    │   │
│  │   Project    │    │   Project    │    │   Results     │   │
│  └──────┬───────┘    └──────┬───────┘    └──────┬───────┘   │
│         │                   │                   │            │
│         ▼                   ▼                   ▼            │
│  ┌─────────────────────────────────────────────────────┐   │
│  │                    Dual Executor                        │   │
│  │  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐  │   │
│  │  │  Execution   │  │  Execution   │  │  State       │  │   │
│  │  │  Manager    │  │  Manager    │  │  Comparison  │  │   │
│  │  │   (C)       │  │   (SPARK)   │  │    Engine    │  │   │
│  │  └──────┬──────┘  └──────┬──────┘  └──────┬──────┘  │   │
│  │         │                 │                 │          │   │
│  │         ▼                 ▼                 ▼          │   │
│  │  ┌─────────────────────────────────────────────┐    │   │
│  │  │              Symbolic Execution                │    │   │
│  │  │  ┌─────────┐      ┌─────────┐      ┌─────────┐  │    │   │
│  │  │  │  angr   │      │  angr   │      │  angr   │  │    │   │
│  │  │  │ Project │      │ Project │      │ States  │  │    │   │
│  │  │  │   (C)   │      │ (SPARK)  │      │ (Both)  │  │    │   │
│  │  │  └─────────┘      └─────────┘      └─────────┘  │    │   │
│  │  └─────────────────────────────────────────────┘    │   │
│  └─────────────────────────────────────────────────────┘   │
│                         │                                   │
│                         ▼                                   │
│  ┌─────────────────────────────────────────────────────┐   │
│  │                    SMT Solver Layer                     │   │
│  │  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐  │   │
│  │  │  Z3 Solver  │  │ Claripy to  │  │  Equivalence │  │   │
│  │  │             │  │   Z3        │  │   Checking   │  │   │
│  │  │             │  │ Converter   │  │              │  │   │
│  │  └─────────────┘  └─────────────┘  └─────────────┘  │   │
│  └─────────────────────────────────────────────────────┘   │
│                         │                                   │
│                         ▼                                   │
│  ┌─────────────────────────────────────────────────────┐   │
│  │                    ABI Handling Layer                   │   │
│  │  ┌─────────────────┐  ┌─────────────────┐            │   │
│  │  │  Memory Layout   │  │  Calling         │            │   │
│  │  │  Extractor       │  │  Convention      │            │   │
│  │  │  (DWARF)         │  │  Handler         │            │   │
│  │  └─────────────────┘  └─────────────────┘            │   │
│  └─────────────────────────────────────────────────────┘   │
│                                                                  │
└─────────────────────────────────────────────────────────────┘
```

## 📁 Module Structure

### Core Modules (`core/`)

#### 1. `executor.py` - Dual Executor

**Purpose**: Manages the simultaneous symbolic execution of C and SPARK binaries.

**Key Classes**:
- `DualExecutor`: Main class that coordinates dual execution
- `ExecutionConfig`: Configuration for execution parameters
- `ExecutionResult`: Results of dual execution

**Responsibilities**:
- Load both binaries into angr projects
- Create symbolic input for both binaries
- Set up initial states with proper ABI conventions
- Execute binaries in various modes (independent, step-by-step, synchronized)
- Collect terminal states for comparison

**Execution Modes**:
1. **Independent**: Execute both binaries to completion, then compare terminal states
2. **Step-by-Step**: Step both binaries in lockstep, comparing states at each step
3. **Synchronized**: Synchronize execution at function boundaries

#### 2. `state_comparer.py` - State Comparer

**Purpose**: Compares pairs of terminal states from C and SPARK execution.

**Key Classes**:
- `StateComparer`: Manages state comparison process
- `StatePair`: Represents a pair of states from both binaries
- `ComparisonResult`: Results of comparing a state pair

**Responsibilities**:
- Determine if states are compatible (share overlapping input constraints)
- Check equivalence of memory and register values
- Generate counterexamples when differences are found
- Maintain statistics about comparisons

**Compatibility Check**: Two states are compatible if there exists an input that satisfies both sets of path constraints.

**Equivalence Check**: Two compatible states are equivalent if they produce the same memory and register values for all inputs in their intersection.

#### 3. `smt_solver.py` - SMT Solver

**Purpose**: Uses Z3 to perform equivalence checking between states.

**Key Classes**:
- `SMTSolver`: Main SMT solver interface
- `EquivalenceResult`: Enum for equivalence results
- `Counterexample`: Concrete input values that demonstrate differences

**Responsibilities**:
- Convert claripy expressions to Z3 expressions
- Extract constraints from angr states
- Check state compatibility using SMT
- Check equivalence of memory and registers
- Generate counterexamples from satisfying models
- Use unsat core optimization for efficient solving

**Unsat Core Optimization**: When the solver determines that constraints are unsatisfiable, it can identify which subset of constraints caused the unsatisfiability, helping to pinpoint the source of differences.

### ABI Modules (`abi/`)

#### 1. `memory_layout.py` - Memory Layout Extractor

**Purpose**: Extracts type information and memory layout from DWARF debug data.

**Key Classes**:
- `MemoryLayoutExtractor`: Parses DWARF information from binaries
- `TypeInfo`: Information about types (records, arrays, pointers, base types)
- `FieldInfo`: Information about fields in records
- `FunctionInfo`: Information about functions

**Responsibilities**:
- Parse ELF files and extract DWARF debug information
- Build type hierarchy with sizes and field offsets
- Extract function signatures and calling conventions
- Identify global variable locations
- Provide queries for type information

**DWARF Parsing**: Uses `pyelftools` to parse DWARF Debugging Information Entries (DIEs) and extract:
- Type definitions (structs, arrays, pointers, base types)
- Field offsets within structs
- Function parameters and return types
- Global variable addresses

#### 2. `spark_abi.py` - SPARK ABI Handler

**Purpose**: Manages SPARK-specific ABI considerations.

**Key Classes**:
- `SPARKABIHandler`: Main ABI handler
- `ABIMapping`: Mapping between C and SPARK types
- `FunctionMapping`: Mapping between C and SPARK functions

**Responsibilities**:
- Map C types to SPARK types
- Handle calling convention differences
- Manage memory layout synchronization
- Set up angr states with proper ABI conventions
- Synchronize memory between C and SPARK states

**Type Mappings**: Predefined mappings between common C and SPARK types:
- `int` ↔ `Integer`
- `unsigned int` ↔ `Natural`
- `float` ↔ `Float`
- `double` ↔ `Long_Float`
- Pointers ↔ `System.Address` or access types

**Calling Convention**: SPARK uses the native C ABI by default, so standard System V AMD64 ABI applies:
- First 6 integer/pointer args: rdi, rsi, rdx, rcx, r8, r9
- First 8 floating point args: xmm0-xmm7
- Additional args on stack
- Return value in rax (or xmm0 for floating point)

### Compiler Modules (`compiler/`)

#### 1. `constraints.py` - Compiler Constraints

**Purpose**: Defines compiler flags and constraints for SPARK binaries.

**Key Classes**:
- `SPARKCompilerConstraints`: Main constraints class
- `CompilerFlag`: Individual compiler flag with metadata
- `CompilerProfile`: Complete compiler configuration
- `OptimizationLevel`: Optimization level enum

**Responsibilities**:
- Define essential flags for symbolic execution
- Provide optimization constraints for different levels
- Generate compilation commands
- Validate compilation flags
- Generate GPRbuild project files

**Essential Flags**:
- `-gnatX`: Enable SPARK mode
- `-gnatR`: Generate DWARF debug info with SPARK extensions
- `-gnatN`: Disable runtime checks (preconditions, assertions)
- `-g`: Standard debug information
- `-O0`: No optimization
- `-fno-inline`: Disable inlining
- `-fno-strict-aliasing`: Disable strict aliasing
- `-fstack-protector-none`: Disable stack protector
- `-fno-omit-frame-pointer`: Keep frame pointers

**Why These Flags?**:
1. **Debug Info**: `-g -gnatR` provides DWARF data for memory layout extraction
2. **No Optimization**: `-O0` prevents optimizations that could eliminate variables or change control flow
3. **No Inlining**: `-fno-inline` ensures functions remain separate for matching
4. **No Runtime Checks**: `-gnatN` prevents SPARK runtime checks from causing path divergence
5. **Frame Pointers**: `-fno-omit-frame-pointer` helps with stack analysis

## 🔄 Workflow

### 1. Binary Loading

```python
# Load both binaries
executor = DualExecutor('c_binary', 'spark_binary')
```

- Load C binary at base address `0x400000`
- Load SPARK binary at base address `0x500000` (to avoid conflicts)
- Extract entry points and verify they exist

### 2. Symbolic Execution Setup

```python
# Create symbolic input
input_buf = executor._create_symbolic_input()

# Set up initial states
c_state = executor._setup_initial_state(c_project, input_buf)
spark_state = executor._setup_initial_state(spark_project, input_buf)
```

- Create symbolic memory buffer for input
- Set up stack and registers for main function
- Configure symbolic execution options
- Place input at known memory address (`0x7fffffffe000`)

### 3. Execution

```python
# Execute both binaries
c_terminal_states = executor._execute_binary(c_project, c_initial_state)
spark_terminal_states = executor._execute_binary(spark_project, spark_initial_state)
```

- Create simulation managers for both binaries
- Run symbolic execution until completion or timeout
- Collect terminal states (deadended + ended)

### 4. State Comparison

```python
# Compare terminal states
comparison_results = state_comparer.compare_state_sets(
    c_terminal_states, spark_terminal_states
)
```

For each pair of states:
1. **Compatibility Check**: Use SMT solver to check if path constraints overlap
2. **Equivalence Check**: If compatible, check if outputs are equivalent
3. **Counterexample Generation**: If different, generate concrete inputs

### 5. Result Analysis

```python
# Analyze results
for result in comparison_results:
    if result.equivalence == EquivalenceResult.DIFFERENT:
        print(f"Difference found: {result.counterexample}")
```

- Count equivalent vs. different states
- Collect counterexamples
- Generate summary statistics

## 🔧 Key Design Decisions

### 1. Dual Execution vs. Single Execution

**Decision**: Execute both binaries independently, then compare terminal states.

**Rationale**: 
- Simpler implementation
- Allows each binary to explore its full state space
- Easier to handle different execution paths
- Can still detect differences even if execution paths diverge

**Alternative**: Step-by-step synchronized execution would be more precise but:
- More complex to implement
- Requires matching basic blocks between binaries
- May miss differences if synchronization points don't align

### 2. Memory Address Handling

**Decision**: Use different base addresses for C and SPARK binaries.

**Rationale**:
- Prevents address conflicts when loading both binaries
- Allows both binaries to be loaded in the same address space
- Memory layout extractor can handle address translation

**Implementation**:
- C binary: `0x400000`
- SPARK binary: `0x500000`
- Input/output memory: `0x7fffffffe000` (shared between both)

### 3. SMT Solver Choice

**Decision**: Use Z3 with claripy to Z3 conversion.

**Rationale**:
- Z3 is mature, well-documented, and widely used
- Provides unsat core optimization
- Good performance on bit-vector problems
- Python bindings are excellent

**Alternative**: Use angr's built-in solver (which uses Z3 internally) but:
- Less control over solver configuration
- Harder to implement unsat core optimization
- Limited access to solver internals

### 4. DWARF Parsing

**Decision**: Use `pyelftools` for DWARF parsing.

**Rationale**:
- Pure Python implementation
- Well-maintained and widely used
- Good documentation
- Handles all DWARF versions

**Alternative**: Use `dwarfgrammar` or custom parsing but:
- More complex
- Less tested
- May not handle all DWARF variants

### 5. Input Handling

**Decision**: Use memory-mapped input at fixed addresses.

**Rationale**:
- Simple to implement in both C and SPARK
- Easy to set up in angr states
- Allows both binaries to access the same input
- Can be extended to handle command-line arguments

**Implementation**:
- Input placed at `0x7fffffffe000`
- Output read from `0x7fffffffe008` onwards
- Both binaries access the same memory locations

## 🎯 SPARK-Specific Considerations

### 1. Calling Convention

**Challenge**: SPARK uses the native C ABI, but needs explicit convention specification.

**Solution**: 
- Use `pragma Convention(C, ...)` for exported functions
- GNAT generates standard C-compatible symbol names with `_` prefix
- Standard System V AMD64 ABI applies

### 2. Memory Layout

**Challenge**: SPARK records may have different padding than C structs.

**Solution**:
- Use `-gnatR` to generate precise DWARF debug info
- Extract field offsets from DWARF
- Handle layout differences during memory synchronization
- Provide warnings when layouts differ

### 3. Runtime Checks

**Challenge**: SPARK runtime checks (preconditions, assertions) can cause path divergence.

**Solution**:
- Compile with `-gnatN` to disable runtime checks
- This ensures both binaries follow the same execution paths
- Runtime checks can be verified separately if needed

### 4. Data Types

**Challenge**: SPARK types don't always map directly to C types.

**Solution**:
- Predefined type mappings for common types
- Extract type information from DWARF
- Handle type conversions during comparison
- Provide warnings for type mismatches

### 5. Compiler Optimizations

**Challenge**: Optimizations can prevent SMT solver from proving equivalence.

**Solution**:
- Use `-O0` (no optimization) for symbolic execution
- Disable inlining (`-fno-inline`) to preserve function boundaries
- Disable strict aliasing (`-fno-strict-aliasing`) for memory analysis
- Keep frame pointers (`-fno-omit-frame-pointer`) for stack analysis

## 📊 Performance Considerations

### 1. State Explosion

**Challenge**: Symbolic execution can generate many states.

**Mitigations**:
- Limit maximum steps (`--max-steps`)
- Use timeout (`--timeout`)
- Focus on terminal states rather than all intermediate states
- Use step-by-step mode for detailed analysis of specific paths

### 2. SMT Solver Performance

**Challenge**: Complex constraints can cause solver timeouts.

**Mitigations**:
- Use unsat core optimization to identify problematic constraints
- Limit memory regions to check
- Use incremental solving where possible
- Provide timeout configuration

### 3. Memory Usage

**Challenge**: Symbolic execution can consume large amounts of memory.

**Mitigations**:
- Set memory limits
- Use efficient data structures
- Clean up unused states
- Provide memory usage monitoring

## 🔮 Future Enhancements

### 1. Synchronized Execution

- Implement synchronization at function boundaries
- Match basic blocks between binaries
- Provide more precise comparison points

### 2. Advanced Type Handling

- Support for more complex types (discriminated records, variants)
- Better handling of array bounds
- Support for SPARK-specific types (modular types, etc.)

### 3. Path Exploration Strategies

- Implement guided path exploration to focus on likely differences
- Use coverage information to prioritize paths
- Implement path merging for similar states

### 4. Incremental Verification

- Verify functions individually rather than whole programs
- Support for incremental verification of code changes
- Integration with build systems

### 5. Better Counterexample Generation

- Generate minimal counterexamples
- Provide more detailed difference information
- Support for generating test cases in various formats

### 6. Visualization

- Visualize execution paths
- Show state comparison results graphically
- Provide interactive exploration of differences

## 📚 References

1. **"Finding a Crab in the C: Assured Translation via Comparative Symbolic Execution"** - Original paper describing the comparative symbolic execution approach
2. **angr documentation** - https://angr.io/
3. **Z3 documentation** - https://z3prover.github.io/
4. **GNAT User's Guide** - https://docs.adacore.com/gnat_ugn-docs/html/gnat_ugn.html
5. **SPARK User's Guide** - https://docs.adacore.com/spark2014-docs/html/lrm/index.html
6. **DWARF specification** - http://dwarfstd.org/
7. **System V AMD64 ABI** - https://www.uclibc.org/docs/psABI-x86_64.pdf
