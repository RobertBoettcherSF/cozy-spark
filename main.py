#!/usr/bin/env python3
"""
Cozy-Spark: Comparative Symbolic Execution for C to Ada SPARK Translation Verification

This is the main entry point for the framework. It provides a command-line interface
for running comparative symbolic execution on C and Ada SPARK binaries.

Usage:
    python main.py c_binary spark_binary [options]

Example:
    python main.py examples/c_example examples/spark_example --input-size 16 --max-steps 1000
"""

import argparse
import logging
import sys
import os
from typing import Optional, List

# Set up logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


def setup_environment():
    """Set up the Python environment for angr and Z3."""
    try:
        import angr
        import z3
        import claripy
        logger.info("All required packages are available")
        return True
    except ImportError as e:
        logger.error(f"Missing required package: {e}")
        logger.error("Please install: pip install angr z3 claripy")
        return False


def main():
    """Main entry point for Cozy-Spark."""
    parser = create_parser()
    args = parser.parse_args()
    
    # Set up environment
    if not setup_environment():
        sys.exit(1)
    
    # Set up logging level
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)
    elif args.quiet:
        logging.getLogger().setLevel(logging.WARNING)
    
    # Run the analysis
    try:
        if args.command == 'run':
            run_analysis(args)
        elif args.command == 'check':
            check_compilation(args)
        elif args.command == 'info':
            show_info(args)
        else:
            parser.print_help()
    except Exception as e:
        logger.error(f"Error: {e}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        sys.exit(1)


def create_parser():
    """Create the argument parser."""
    parser = argparse.ArgumentParser(
        description='Cozy-Spark: Comparative Symbolic Execution for C to Ada SPARK Translation Verification',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s run c_binary spark_binary                    Run comparative analysis
  %(prog)s check spark_binary                           Check compilation flags
  %(prog)s info spark_binary                            Show binary info
        """
    )
    
    subparsers = parser.add_subparsers(dest='command', help='Available commands')
    
    # Run command
    run_parser = subparsers.add_parser('run', help='Run comparative symbolic execution')
    run_parser.add_argument('c_binary', help='Path to the C binary')
    run_parser.add_argument('spark_binary', help='Path to the Ada SPARK binary')
    run_parser.add_argument('--input-size', type=int, default=8, 
                           help='Size of symbolic input in bytes (default: 8)')
    run_parser.add_argument('--max-steps', type=int, default=10000,
                           help='Maximum number of execution steps (default: 10000)')
    run_parser.add_argument('--timeout', type=int, default=300,
                           help='Timeout in seconds (default: 300)')
    run_parser.add_argument('--mode', choices=['independent', 'step-by-step', 'synchronized'],
                           default='independent',
                           help='Execution mode (default: independent)')
    run_parser.add_argument('--no-memory-check', action='store_true',
                           help='Disable memory equivalence checking')
    run_parser.add_argument('--no-register-check', action='store_true',
                           help='Disable register equivalence checking')
    run_parser.add_argument('--output', '-o', help='Output file for results')
    
    # Check command
    check_parser = subparsers.add_parser('check', help='Check compilation flags')
    check_parser.add_argument('binary', help='Path to the binary to check')
    check_parser.add_argument('--flags', nargs='+', default=[],
                              help='Compiler flags to validate')
    
    # Info command
    info_parser = subparsers.add_parser('info', help='Show binary information')
    info_parser.add_argument('binary', help='Path to the binary')
    info_parser.add_argument('--types', action='store_true', help='Show type information')
    info_parser.add_argument('--functions', action='store_true', help='Show function information')
    info_parser.add_argument('--globals', action='store_true', help='Show global variables')
    
    # Global options
    parser.add_argument('--verbose', '-v', action='store_true', help='Enable verbose output')
    parser.add_argument('--quiet', '-q', action='store_true', help='Suppress non-error output')
    
    return parser


def run_analysis(args):
    """Run the comparative symbolic execution analysis."""
    from core.executor import DualExecutor, ExecutionConfig, ExecutionMode
    from core.state_comparer import StateComparer
    from core.smt_solver import SMTSolver
    from abi.spark_abi import SPARKABIHandler
    import json
    
    logger.info(f"Starting comparative analysis of {args.c_binary} and {args.spark_binary}")
    
    # Create configuration
    config = ExecutionConfig(
        max_steps=args.max_steps,
        timeout=args.timeout,
        input_size=args.input_size,
        mode=ExecutionMode[args.mode.upper()],
        check_memory=not args.no_memory_check,
        check_registers=not args.no_register_check
    )
    
    # Create and run executor
    executor = DualExecutor(args.c_binary, args.spark_binary, config)
    
    logger.info("Executing binaries...")
    if args.mode == 'step-by-step':
        result = executor.execute_step_by_step(max_steps=args.max_steps)
    else:
        result = executor.execute_dual()
    
    # Print results
    print("\n" + "="*60)
    print("ANALYSIS RESULTS")
    print("="*60)
    print(result)
    
    # Print detailed comparison results
    print("\n" + "="*60)
    print("DETAILED COMPARISONS")
    print("="*60)
    
    for i, comp_result in enumerate(result.comparison_results):
        print(f"\nComparison {i+1}:")
        print(comp_result)
    
    # Print counterexamples
    counterexamples = executor.get_counterexamples()
    if counterexamples:
        print("\n" + "="*60)
        print("COUNTEREXAMPLES FOUND")
        print("="*60)
        for i, ce in enumerate(counterexamples):
            print(f"\nCounterexample {i+1}:")
            print(ce)
    
    # Print summary
    print("\n" + "="*60)
    print("SUMMARY")
    print("="*60)
    summary = executor.get_summary()
    for key, value in summary.items():
        print(f"{key:20}: {value}")
    
    # Save results if output file specified
    if args.output:
        save_results(args.output, result, summary, counterexamples)
        logger.info(f"Results saved to {args.output}")
    
    # Return exit code based on results
    if counterexamples:
        logger.warning("Counterexamples found - translations may not be equivalent")
        sys.exit(1)
    else:
        logger.info("No counterexamples found - translations appear equivalent")
        sys.exit(0)


def check_compilation(args):
    """Check compilation flags for a binary."""
    from compiler.constraints import SPARKCompilerConstraints
    
    logger.info(f"Checking compilation flags for {args.binary}")
    
    if args.flags:
        # Validate provided flags
        is_valid, warnings = SPARKCompilerConstraints.validate_compilation_flags(args.flags)
        
        print("\n" + "="*60)
        print("COMPILATION FLAG VALIDATION")
        print("="*60)
        
        if is_valid:
            print("✓ Flags are valid for symbolic execution")
        else:
            print("✗ Flags have issues:")
            for warning in warnings:
                print(f"  - {warning}")
        
        if warnings:
            print("\nRecommendations:")
            for warning in warnings:
                print(f"  - {warning}")
    else:
        # Show recommended flags
        recommendations = SPARKCompilerConstraints.get_compilation_recommendations()
        
        print("\n" + "="*60)
        print("RECOMMENDED COMPILATION FLAGS")
        print("="*60)
        
        for scenario, info in recommendations.items():
            print(f"\n{scenario.upper()}:")
            print(f"  Description: {info['description']}")
            print(f"  Command: {info['command']}")
            if info.get('notes'):
                print("  Notes:")
                for note in info['notes']:
                    print(f"    - {note}")


def show_info(args):
    """Show information about a binary."""
    from abi.memory_layout import MemoryLayoutExtractor
    
    logger.info(f"Extracting information from {args.binary}")
    
    extractor = MemoryLayoutExtractor(args.binary)
    
    print("\n" + "="*60)
    print(f"BINARY INFORMATION: {args.binary}")
    print("="*60)
    
    if args.types or not (args.functions or args.globals):
        print("\nTYPES:")
        types = extractor.get_all_types()
        for name, type_info in types.items():
            print(f"  {type_info}")
    
    if args.functions or not (args.types or args.globals):
        print("\nFUNCTIONS:")
        functions = extractor.get_all_functions()
        for name, func_info in functions.items():
            print(f"  {func_info}")
    
    if args.globals or not (args.types or args.functions):
        print("\nGLOBAL VARIABLES:")
        for name, (addr, type_name) in extractor.globals.items():
            print(f"  {name}: 0x{addr:x} : {type_name}")


def save_results(output_file: str, result, summary: dict, counterexamples: List):
    """Save results to a JSON file."""
    import json
    from dataclasses import asdict
    
    output = {
        'summary': summary,
        'result': {
            'c_terminal_states': len(result.c_terminal_states),
            'spark_terminal_states': len(result.spark_terminal_states),
            'comparisons': len(result.comparison_results),
            'errors': result.errors
        },
        'comparisons': [],
        'counterexamples': []
    }
    
    # Convert comparison results
    for comp in result.comparison_results:
        comp_dict = {
            'equivalence': comp.equivalence.value,
            'compatible': comp.compatible,
            'memory_differences': comp.memory_differences,
            'register_differences': comp.register_differences
        }
        if comp.counterexample:
            comp_dict['counterexample'] = asdict(comp.counterexample)
        output['comparisons'].append(comp_dict)
    
    # Convert counterexamples
    for ce in counterexamples:
        output['counterexamples'].append(asdict(ce))
    
    with open(output_file, 'w') as f:
        json.dump(output, f, indent=2)


if __name__ == '__main__':
    main()
