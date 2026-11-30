# Cozy-Spark: Comparative Symbolic Execution for C to Ada SPARK Translation Verification

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/downloads/)

**Cozy-Spark** is a framework for verifying automated translations from C to Ada SPARK using comparative symbolic execution. Inspired by the 2026 paper *"Finding a Crab in the C: Assured Translation via Comparative Symbolic Execution,"* this tool performs dual symbolic execution of C and Ada SPARK binaries to detect semantic differences and generate counterexamples.

## Contents

- [🎯 Overview](#-overview)
- [🏗️ Architecture](#️-architecture)
- [🚀 Quick Start](#-quick-start)
- [📋 Usage](#-usage)
- [🔧 SPARK ABI Handling](#-spark-abi-handling)
- [⚙️ Compiler Constraints](#️-compiler-constraints)
- [📊 Output Interpretation](#-output-interpretation)
- [🔍 Implementation Details](#-implementation-details)
- [📚 Related Work](#-related-work)
- [🤝 Contributing](#-contributing)
- [📄 License](#-license)
- [🙏 Acknowledgments](#-acknowledgments)

## 🎯 Overview

The framework addresses the challenge of verifying that automated translations from C to Ada SPARK preserve semantic equivalence. Unlike traditional testing approaches that can only check specific inputs, Cozy-Spark uses symbolic execution to explore all possible inputs and prove equivalence or find counterexamples.

### Key Features

- **Dual Symbolic Execution**: Simultaneously executes C and Ada SPARK binaries with the same symbolic inputs
- **State Comparison**: Compares terminal states to determine if they are compatible (share overlapping input constraints)
- **SMT-Based Equivalence Checking**: Uses Z3 to check equivalence of memory and register values
- **Counterexample Generation**: Produces concrete test cases when differences are found
- **SPARK ABI Handling**: Manages SPARK-specific calling conventions and memory layout using DWARF debug data
- **Compiler Constraint Management**: Provides guidelines for compiling SPARK code to ensure effective symbolic execution

## 🏗️ Architecture

```
cozy-spark/
├── core/                          # Core comparison engine
│   ├── executor.py               # Dual binary execution manager
│   ├── state_comparer.py          # State compatibility analysis
│   └── smt_solver.py             # Z3-based equivalence checking
├── abi/                           # ABI handling
│   ├── spark_abi.py              # SPARK-specific ABI handlers
│   └── memory_layout.py          # Memory layout extraction from DWARF
├── compiler/                      # Compiler interface
│   └── constraints.py            # Optimization constraints and flags
├── examples/                      # Example C and SPARK code
├── tests/                         # Unit tests
└── main.py                       # CLI entry point
```

### Workflow

1. **Binary Loading**: Load both C and SPARK binaries into angr projects
2. **Symbolic Execution**: Execute both binaries with the same symbolic input
3. **State Collection**: Collect terminal states from both executions
4. **Compatibility Check**: Determine if state pairs have overlapping input constraints
5. **Equivalence Check**: Use SMT solver to verify memory and register equivalence
6. **Counterexample Generation**: If differences found, generate concrete inputs

## 🚀 Quick Start

### Prerequisites

- Python 3.8+
- pip (Python package manager)
- GNAT (Ada compiler) for SPARK compilation
- GCC for C compilation

### Installation

```bash
# Clone the repository
git clone https://github.com/RobertBoettcherSF/cozy-spark.git
cd cozy-spark

# Create virtual environment
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install angr z3 pyelftools
```

### Compiling Examples

```bash
# Compile C example
gcc -g -O0 -fno-omit-frame-pointer -fstack-protector-none examples/simple_math.c -o examples/simple_math

# Compile SPARK example (requires GNAT)
gnatmake examples/simple_math.adb -o examples/simple_math_spark \
  -gnatX -gnatR -gnatN -g -O0 \
  -fno-inline -fno-strict-aliasing -fstack-protector-none -fno-omit-frame-pointer
```

### Running Analysis

```bash
# Run comparative analysis
python main.py run examples/simple_math examples/simple_math_spark

# With custom options
python main.py run examples/simple_math examples/simple_math_spark \
  --input-size 16 \
  --max-steps 1000 \
  --mode step-by-step \
  --output results.json
```

### Checking Compilation Flags

```bash
# Validate compilation flags
python main.py check examples/simple_math_spark --flags -gnatX -gnatR -O0

# Show recommended flags
python main.py check examples/simple_math_spark
```

### Extracting Binary Information

```bash
# Show type and function information
python main.py info examples/simple_math_spark --types --functions
```

## 📋 Usage

### Command Line Interface

```
usage: main.py [-h] [--verbose] [--quiet] {run,check,info} ...

Cozy-Spark: Comparative Symbolic Execution for C to Ada SPARK Translation Verification

positional arguments:
  {run,check,info}  Available commands
    run             Run comparative symbolic execution
    check           Check compilation flags
    info            Show binary information

optional arguments:
  --verbose, -v   Enable verbose output
  --quiet, -q    Suppress non-error output
```

#### Run Command

```
main.py run [-h] [--input-size INPUT_SIZE] [--max-steps MAX_STEPS] 
            [--timeout TIMEOUT] [--mode {independent,step-by-step,synchronized}]
            [--no-memory-check] [--no-register-check] [--output OUTPUT]
            c_binary spark_binary
```

- `c_binary`: Path to the C binary
- `spark_binary`: Path to the Ada SPARK binary
- `--input-size`: Size of symbolic input in bytes (default: 8)
- `--max-steps`: Maximum number of execution steps (default: 10000)
- `--timeout`: Timeout in seconds (default: 300)
- `--mode`: Execution mode (independent, step-by-step, synchronized)
- `--no-memory-check`: Disable memory equivalence checking
- `--no-register-check`: Disable register equivalence checking
- `--output`: Output file for results

#### Check Command

```
main.py check [-h] [--flags FLAGS [FLAGS ...]] binary
```

- `binary`: Path to the binary to check
- `--flags`: Compiler flags to validate

#### Info Command

```
main.py info [-h] [--types] [--functions] [--globals] binary
```

- `binary`: Path to the binary
- `--types`: Show type information
- `--functions`: Show function information
- `--globals`: Show global variables

## 🔧 SPARK ABI Handling

### Challenges Addressed

1. **Calling Convention**: SPARK uses the native C ABI by default, but explicit `pragma Convention(C, ...)` ensures stability
2. **Memory Layout**: DWARF debug data (`-gnatR`) provides precise field offsets for records
3. **Data Structures**: SPARK records map to C structs with deterministic layout
4. **Runtime Checks**: Disabled with `-gnatN` to prevent path divergence

### Memory Layout Extraction

The framework uses `pyelftools` to parse DWARF debug information and extract:
- Type sizes and field offsets for records
- Array dimensions and element types
- Function signatures and calling conventions
- Global variable locations

## ⚙️ Compiler Constraints

### Essential Flags for SPARK

| Flag | Purpose | Required |
|------|---------|----------|
| `-gnatX` | Enable SPARK mode | ✅ |
| `-gnatR` | Generate DWARF debug info | ✅ |
| `-gnatN` | Disable runtime checks | ✅ |
| `-g` | Standard debug information | ✅ |
| `-O0` | No optimization | ✅ |
| `-fno-inline` | Disable inlining | ✅ |
| `-fno-strict-aliasing` | Disable strict aliasing | ✅ |
| `-fstack-protector-none` | Disable stack protector | ✅ |
| `-fno-omit-frame-pointer` | Keep frame pointers | ✅ |

### Recommended Compilation Command

```bash
gnatmake source.adb -o output \
  -gnatX -gnatR -gnatN -g -O0 \
  -fno-inline -fno-strict-aliasing \
  -fstack-protector-none -fno-omit-frame-pointer
```

### GPRbuild Project File

```ada
project My_Project is
   for Source_Dirs use ("src");
   for Object_Dir use "obj";
   for Exec_Dir use "bin";
   for Main use ("main.adb");
   
   package Compiler is
      for Default_Switches ("Ada") use
         ("-gnatX", "-gnatR", "-gnatN", "-g", "-O0",
          "-fno-inline", "-fno-strict-aliasing",
          "-fstack-protector-none", "-fno-omit-frame-pointer");
   end Compiler;
end My_Project;
```

## 📊 Output Interpretation

### Equivalence Results

- **EQUIVALENT**: Both binaries produce the same outputs for all inputs
- **DIFFERENT**: Binaries produce different outputs for some inputs
- **INCOMPATIBLE**: No overlapping inputs (paths don't intersect)
- **UNKNOWN**: Could not determine equivalence

### Counterexamples

When differences are found, Cozy-Spark generates counterexamples showing:
- Concrete input values that trigger the difference
- Output values from both binaries
- Memory locations where values differ

## 🔍 Implementation Details

### SMT Solver Integration

The framework uses Z3 with the following features:
- **Unsat Core Optimization**: Identifies which constraints cause unsatisfiability
- **Model Generation**: Produces concrete values for counterexamples
- **Bit-Vector Arithmetic**: Handles machine-level integer operations

### Claripy to Z3 Conversion

The SMT solver includes a converter from angr's claripy expressions to Z3 expressions, enabling:
- Path constraint extraction
- Memory and register equivalence checking
- Efficient solving with Z3's optimized algorithms

### State Comparison Strategy

1. **Compatibility Check**: Determine if two states share any input constraints
2. **Equivalence Check**: Verify that all outputs are equivalent under compatible inputs
3. **Difference Analysis**: Identify specific memory locations and registers that differ

## 📚 Related Work

This framework is inspired by:
- **"Finding a Crab in the C: Assured Translation via Comparative Symbolic Execution"** (2026) - The original paper describing comparative symbolic execution for C to Rust translation
- **angr** - A powerful binary analysis framework
- **Z3** - Microsoft's SMT solver
- **GNAT** - The GNU Ada compiler
- **SPARK** - A formally verifiable subset of Ada

## 🤝 Contributing

Contributions are welcome! Please feel free to submit issues or pull requests.

### Development Setup

```bash
# Install development dependencies
pip install -r requirements-dev.txt

# Run tests
pytest tests/
```

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## 🙏 Acknowledgments

- The original **cozy** tool authors for the comparative symbolic execution approach
- The **angr** team for their excellent binary analysis framework
- The **Z3** developers for their powerful SMT solver
- The **AdaCore** team for GNAT and SPARK
