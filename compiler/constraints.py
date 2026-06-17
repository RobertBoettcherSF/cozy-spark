"""
Compiler Constraints for Ada SPARK

Defines the specific compiler flags and constraints needed to ensure
that SPARK binaries can be effectively analyzed by comparative symbolic execution.

This addresses the challenge mentioned in the paper about compiler optimizations
preventing the SMT solver from proving equivalence.
"""

from typing import Dict, List, Optional, Tuple, Any
from dataclasses import dataclass, field
from enum import Enum
import logging

logger = logging.getLogger(__name__)


class OptimizationLevel(Enum):
    """Optimization levels for GNAT."""
    O0 = "-O0"  # No optimization
    O1 = "-O1"  # Basic optimization
    O2 = "-O2"  # Standard optimization
    O3 = "-O3"  # Aggressive optimization
    Os = "-Os"  # Optimize for size
    Ofast = "-Ofast"  # Fastest, may break strict standards compliance


@dataclass
class CompilerFlag:
    """A single compiler flag with its purpose and impact."""
    flag: str
    description: str
    required: bool = False
    impact: str = ""  # 'high', 'medium', 'low'
    conflicts_with: List[str] = field(default_factory=list)
    
    def __str__(self):
        req = "[REQUIRED]" if self.required else ""
        return f"{self.flag:20} {self.description} {req}"


@dataclass
class CompilerProfile:
    """A complete compiler profile with all necessary flags."""
    name: str
    description: str
    flags: List[CompilerFlag]
    optimization_level: OptimizationLevel = OptimizationLevel.O0
    
    def get_command_line(self, source_file: str, output_file: str = None) -> str:
        """Generate a complete compilation command."""
        if output_file is None:
            output_file = source_file.replace('.ads', '.o').replace('.adb', '.o')
        
        cmd = f"gnatmake {source_file} -o {output_file}"
        
        # Add optimization level
        cmd += f" {self.optimization_level.value}"
        
        # Add all flags
        for flag in self.flags:
            cmd += f" {flag.flag}"
        
        return cmd
    
    def get_gprbuild_flags(self) -> List[str]:
        """Get flags suitable for GPRbuild project files."""
        flags = []
        
        # Add optimization
        flags.append(f"Compiler.Default_Switches(\"{self.optimization_level.value}\");")
        
        # Add other flags
        for flag in self.flags:
            if flag.flag.startswith('-gnat'):
                # GNAT-specific flags
                flags.append(f"Compiler.Default_Switches(\"{flag.flag}\");")
            elif flag.flag.startswith('-f'):
                # GCC-style flags
                flags.append(f"Compiler.Default_Switches(\"{flag.flag}\");")
        
        return flags


class SPARKCompilerConstraints:
    """
    Defines compiler constraints for Ada SPARK to ensure compatibility
    with comparative symbolic execution using angr.
    
    The key challenges addressed:
    1. Compiler optimizations can eliminate variables and change control flow
    2. Inlining can make it difficult to match functions between binaries
    3. Debug information is essential for memory layout extraction
    4. Runtime checks can affect execution paths
    
    Recommendations are based on:
    - The "Finding a Crab in the C" paper's findings about Rust
    - SPARK/GNAT-specific considerations
    - angr's requirements for effective symbolic execution
    """
    
    # Essential flags for all SPARK binaries
    ESSENTIAL_FLAGS = [
        CompilerFlag(
            flag="-gnatR",
            description="Generate DWARF debug info with SPARK-specific extensions",
            required=True,
            impact="high"
        ),
        CompilerFlag(
            flag="-g",
            description="Generate standard debug information",
            required=True,
            impact="high"
        ),
        CompilerFlag(
            flag="-gnatN",
            description="Disable runtime checks (preconditions, assertions)",
            required=True,
            impact="high",
            conflicts_with=["-gnata"]
        ),
        CompilerFlag(
            flag="-gnatp",
            description="Suppress info messages during compilation",
            required=False,
            impact="low"
        ),
        CompilerFlag(
            flag="-fstack-protector-none",
            description="Disable stack protector (can interfere with symbolic execution)",
            required=True,
            impact="medium"
        ),
        CompilerFlag(
            flag="-fno-omit-frame-pointer",
            description="Keep frame pointers (helps with stack analysis)",
            required=True,
            impact="medium"
        ),
    ]
    
    # Optimization constraints
    OPTIMIZATION_CONSTRAINTS = {
        OptimizationLevel.O0: [
            CompilerFlag(
                flag="-O0",
                description="No optimization (recommended for symbolic execution)",
                required=True,
                impact="high"
            )
        ],
        OptimizationLevel.O1: [
            CompilerFlag(
                flag="-O1",
                description="Basic optimization (may cause some issues)",
                required=False,
                impact="medium"
            ),
            CompilerFlag(
                flag="-fno-inline",
                description="Disable inlining (critical for function matching)",
                required=True,
                impact="high"
            ),
            CompilerFlag(
                flag="-fno-strict-aliasing",
                description="Disable strict aliasing (can affect memory analysis)",
                required=True,
                impact="medium"
            ),
        ],
        OptimizationLevel.O2: [
            CompilerFlag(
                flag="-O2",
                description="Standard optimization (not recommended)",
                required=False,
                impact="high"
            ),
            CompilerFlag(
                flag="-fno-inline",
                description="Disable inlining (critical for function matching)",
                required=True,
                impact="high"
            ),
            CompilerFlag(
                flag="-fno-strict-aliasing",
                description="Disable strict aliasing",
                required=True,
                impact="medium"
            ),
            CompilerFlag(
                flag="-fno-delete-null-pointer-checks",
                description="Keep null pointer checks",
                required=True,
                impact="medium"
            ),
            CompilerFlag(
                flag="-fno-tree-vrp",
                description="Disable Value Range Propagation (can eliminate branches)",
                required=True,
                impact="high"
            ),
        ],
    }
    
    # SPARK-specific flags
    SPARK_FLAGS = [
        CompilerFlag(
            flag="-gnatX",
            description="Enable SPARK mode",
            required=True,
            impact="high"
        ),
        CompilerFlag(
            flag="-gnatk",
            description="Check contracts at compile time (SPARK)",
            required=False,
            impact="medium"
        ),
    ]
    
    # Predefined profiles
    PROFILES = {
        'symbolic_execution': CompilerProfile(
            name="symbolic_execution",
            description="Optimized for symbolic execution with angr",
            flags=[
                *ESSENTIAL_FLAGS,
                *SPARK_FLAGS,
                CompilerFlag("-O0", "No optimization"),
                CompilerFlag("-fno-inline", "Disable inlining"),
                CompilerFlag("-fno-strict-aliasing", "Disable strict aliasing"),
            ],
            optimization_level=OptimizationLevel.O0
        ),
        'debug': CompilerProfile(
            name="debug",
            description="Full debug information with minimal optimization",
            flags=[
                *ESSENTIAL_FLAGS,
                *SPARK_FLAGS,
                CompilerFlag("-O0", "No optimization"),
                CompilerFlag("-fno-inline", "Disable inlining"),
            ],
            optimization_level=OptimizationLevel.O0
        ),
        'balanced': CompilerProfile(
            name="balanced",
            description="Balance between optimization and symbolic execution",
            flags=[
                *ESSENTIAL_FLAGS,
                *SPARK_FLAGS,
                CompilerFlag("-O1", "Basic optimization"),
                CompilerFlag("-fno-inline", "Disable inlining"),
                CompilerFlag("-fno-strict-aliasing", "Disable strict aliasing"),
                CompilerFlag("-fno-tree-vrp", "Disable Value Range Propagation"),
            ],
            optimization_level=OptimizationLevel.O1
        ),
    }
    
    @classmethod
    def get_recommended_profile(cls) -> CompilerProfile:
        """Get the recommended compiler profile for symbolic execution."""
        return cls.PROFILES['symbolic_execution']
    
    @classmethod
    def get_essential_flags(cls) -> List[CompilerFlag]:
        """Get the list of essential flags that must be used."""
        return cls.ESSENTIAL_FLAGS.copy()
    
    @classmethod
    def get_spark_flags(cls) -> List[CompilerFlag]:
        """Get SPARK-specific flags."""
        return cls.SPARK_FLAGS.copy()
    
    @classmethod
    def get_optimization_constraints(cls, level: OptimizationLevel) -> List[CompilerFlag]:
        """Get optimization-specific constraints for a given optimization level."""
        return cls.OPTIMIZATION_CONSTRAINTS.get(level, []).copy()
    
    @classmethod
    def get_gprbuild_project_file(cls, project_name: str) -> str:
        """
        Generate a GPRbuild project file with appropriate constraints.
        
        Args:
            project_name: Name of the project
            
        Returns:
            GPRbuild project file content
        """
        profile = cls.get_recommended_profile()
        
        lines = [
            f"project {project_name} is",
            "",
            "   for Source_Dirs use (\"src\");",
            "   for Object_Dir use \"obj\";",
            "   for Exec_Dir use \"bin\";",
            "   for Main use (\"main.adb\");",
            "",
            "   package Compiler is",
            "      for Default_Switches (\"Ada\") use",
        ]
        
        # Add all flags
        all_flags = profile.flags + [
            CompilerFlag(profile.optimization_level.value, "Optimization level")
        ]
        
        flag_strings = []
        for flag in all_flags:
            if flag.flag.startswith('-gnat'):
                flag_strings.append(flag.flag)
        
        # Add common GCC flags
        flag_strings.extend([
            "-O0",
            "-fno-inline",
            "-fno-strict-aliasing",
            "-fstack-protector-none",
            "-fno-omit-frame-pointer"
        ])
        
        lines.append(f"         ({' & '.join(f'\"{f}\"' for f in flag_strings)});")
        lines.append("   end Compiler;")
        lines.append("")
        lines.append("end {project_name};")
        
        return "\n".join(lines)
    
    @classmethod
    def get_gnatmake_command(cls, source_file: str, output_file: str = None) -> str:
        """
        Generate a gnatmake command with appropriate flags.
        
        Args:
            source_file: Path to the source file
            output_file: Optional output file path
            
        Returns:
            Complete gnatmake command
        """
        profile = cls.get_recommended_profile()
        
        if output_file is None:
            output_file = source_file.replace('.adb', '').replace('.ads', '')
        
        cmd = f"gnatmake {source_file} -o {output_file}"
        
        # Add all flags
        for flag in profile.flags:
            cmd += f" {flag.flag}"
        
        # Add optimization level
        cmd += f" {profile.optimization_level.value}"
        
        # Add additional constraints
        cmd += " -fno-inline -fno-strict-aliasing -fstack-protector-none -fno-omit-frame-pointer"
        
        return cmd
    
    @classmethod
    def get_compilation_recommendations(cls) -> Dict[str, Any]:
        """
        Get comprehensive compilation recommendations.
        
        Returns:
            Dictionary with recommendations for different scenarios
        """
        return {
            'symbolic_execution': {
                'description': 'Best for symbolic execution with angr',
                'command': cls.get_gnatmake_command('main.adb'),
                'profile': 'symbolic_execution',
                'notes': [
                    'Disables all optimizations that could interfere with symbolic execution',
                    'Generates comprehensive debug information',
                    'Disables runtime checks to avoid path explosion',
                    'Keeps frame pointers for better stack analysis'
                ]
            },
            'debug': {
                'description': 'Full debug information with minimal optimization',
                'command': cls.get_gnatmake_command('main.adb', 'main_debug'),
                'profile': 'debug',
                'notes': [
                    'Same as symbolic_execution but with additional debug info',
                    'Useful for debugging the comparison process'
                ]
            },
            'production': {
                'description': 'For production builds (not recommended for verification)',
                'command': 'gnatmake main.adb -O2 -gnatR',
                'profile': None,
                'notes': [
                    'Uses optimization which may prevent SMT solver from proving equivalence',
                    'Only use if you understand the implications',
                    'May require additional constraints in the SMT solver'
                ]
            },
            'critical_issues': {
                'description': 'What to do if you encounter issues',
                'recommendations': [
                    'If SMT solver times out: Reduce optimization level to -O0',
                    'If memory layouts differ: Use -gnatR to get better DWARF info',
                    'If functions are inlined: Use -fno-inline to disable inlining',
                    'If paths diverge unexpectedly: Use -gnatN to disable runtime checks',
                    'If register values differ: Check calling convention with -gnatV'
                ]
            }
        }
    
    @classmethod
    def validate_compilation_flags(cls, flags: List[str]) -> Tuple[bool, List[str]]:
        """
        Validate a set of compilation flags for compatibility.
        
        Args:
            flags: List of compilation flags to validate
            
        Returns:
            Tuple of (is_valid, list_of_warnings)
        """
        warnings = []
        is_valid = True
        
        # Check for required flags
        required_flag_names = {f.flag for f in cls.ESSENTIAL_FLAGS if f.required}
        present_flags = set(flags)
        
        for req_flag in required_flag_names:
            if req_flag not in present_flags:
                warnings.append(f"Missing required flag: {req_flag}")
                is_valid = False
        
        # Check for conflicting flags
        for flag in cls.ESSENTIAL_FLAGS:
            for conflict in flag.conflicts_with:
                if flag.flag in present_flags and conflict in present_flags:
                    warnings.append(f"Conflicting flags: {flag.flag} and {conflict}")
                    is_valid = False
        
        # Check optimization level
        opt_flags = [f for f in flags if f.startswith('-O')]
        if len(opt_flags) > 1:
            warnings.append(f"Multiple optimization flags specified: {opt_flags}")
            is_valid = False
        elif len(opt_flags) == 1 and opt_flags[0] not in ['-O0', '-O1']:
            warnings.append(f"Optimization level {opt_flags[0]} may cause issues with symbolic execution")
            # Don't fail, just warn
        
        # Check for inlining
        if '-fno-inline' not in present_flags and '-O' in flags:
            warnings.append("Inlining is enabled, which may make function matching difficult")
        
        return is_valid, warnings
