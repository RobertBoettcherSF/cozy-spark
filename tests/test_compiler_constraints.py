"""
Tests for the compiler constraints module.
"""

import unittest
from compiler.constraints import (
    SPARKCompilerConstraints, 
    OptimizationLevel, 
    CompilerFlag,
    CompilerProfile
)


class TestCompilerConstraints(unittest.TestCase):
    """Test cases for SPARKCompilerConstraints."""
    
    def test_essential_flags(self):
        """Test that essential flags are defined."""
        flags = SPARKCompilerConstraints.get_essential_flags()
        self.assertIsInstance(flags, list)
        self.assertGreater(len(flags), 0)
        
        # Check for required flags
        required_flags = [f.flag for f in flags if f.required]
        self.assertIn('-gnatR', required_flags)
        self.assertIn('-g', required_flags)
        self.assertIn('-gnatN', required_flags)
    
    def test_spark_flags(self):
        """Test SPARK-specific flags."""
        flags = SPARKCompilerConstraints.get_spark_flags()
        self.assertIsInstance(flags, list)
        self.assertGreater(len(flags), 0)
        
        flag_names = [f.flag for f in flags]
        self.assertIn('-gnatX', flag_names)
    
    def test_optimization_constraints(self):
        """Test optimization constraints."""
        constraints = SPARKCompilerConstraints.get_optimization_constraints(OptimizationLevel.O0)
        self.assertIsInstance(constraints, list)
        
        constraints_o2 = SPARKCompilerConstraints.get_optimization_constraints(OptimizationLevel.O2)
        self.assertIsInstance(constraints_o2, list)
    
    def test_recommended_profile(self):
        """Test recommended profile."""
        profile = SPARKCompilerConstraints.get_recommended_profile()
        self.assertIsInstance(profile, CompilerProfile)
        self.assertEqual(profile.name, "symbolic_execution")
        self.assertEqual(profile.optimization_level, OptimizationLevel.O0)
    
    def test_gnatmake_command(self):
        """Test gnatmake command generation."""
        cmd = SPARKCompilerConstraints.get_gnatmake_command("test.adb", "test_output")
        self.assertIsInstance(cmd, str)
        self.assertIn("gnatmake", cmd)
        self.assertIn("test.adb", cmd)
        self.assertIn("-gnatX", cmd)
        self.assertIn("-gnatR", cmd)
        self.assertIn("-O0", cmd)
    
    def test_gprbuild_project_file(self):
        """Test GPRbuild project file generation."""
        project = SPARKCompilerConstraints.get_gprbuild_project_file("Test_Project")
        self.assertIsInstance(project, str)
        self.assertIn("project Test_Project", project)
        self.assertIn("Compiler.Default_Switches", project)
    
    def test_compilation_recommendations(self):
        """Test compilation recommendations."""
        recommendations = SPARKCompilerConstraints.get_compilation_recommendations()
        self.assertIsInstance(recommendations, dict)
        self.assertIn('symbolic_execution', recommendations)
        self.assertIn('debug', recommendations)
        self.assertIn('production', recommendations)
    
    def test_validate_compilation_flags(self):
        """Test flag validation."""
        # Test valid flags
        is_valid, warnings = SPARKCompilerConstraints.validate_compilation_flags([
            '-gnatX', '-gnatR', '-gnatN', '-g', '-O0'
        ])
        self.assertTrue(is_valid)
        
        # Test missing required flags
        is_valid, warnings = SPARKCompilerConstraints.validate_compilation_flags([
            '-O0'
        ])
        self.assertFalse(is_valid)
        self.assertGreater(len(warnings), 0)
        
        # Test conflicting flags
        is_valid, warnings = SPARKCompilerConstraints.validate_compilation_flags([
            '-gnatN', '-gnata'
        ])
        self.assertFalse(is_valid)
        self.assertGreater(len(warnings), 0)


class TestCompilerFlag(unittest.TestCase):
    """Test cases for CompilerFlag."""
    
    def test_flag_creation(self):
        """Test flag creation."""
        flag = CompilerFlag(
            flag="-test",
            description="Test flag",
            required=True,
            impact="high"
        )
        self.assertEqual(flag.flag, "-test")
        self.assertEqual(flag.description, "Test flag")
        self.assertTrue(flag.required)
        self.assertEqual(flag.impact, "high")
    
    def test_flag_str(self):
        """Test flag string representation."""
        flag = CompilerFlag(
            flag="-test",
            description="Test flag",
            required=True
        )
        result = str(flag)
        self.assertIn("-test", result)
        self.assertIn("Test flag", result)
        self.assertIn("[REQUIRED]", result)


class TestOptimizationLevel(unittest.TestCase):
    """Test cases for OptimizationLevel enum."""
    
    def test_enum_values(self):
        """Test enum values."""
        self.assertEqual(OptimizationLevel.O0.value, "-O0")
        self.assertEqual(OptimizationLevel.O1.value, "-O1")
        self.assertEqual(OptimizationLevel.O2.value, "-O2")
        self.assertEqual(OptimizationLevel.O3.value, "-O3")
        self.assertEqual(OptimizationLevel.Os.value, "-Os")
        self.assertEqual(OptimizationLevel.Ofast.value, "-Ofast")


if __name__ == '__main__':
    unittest.main()
