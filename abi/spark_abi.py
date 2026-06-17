"""
SPARK ABI Handler

Manages SPARK-specific ABI considerations for comparative symbolic execution.
This includes handling calling conventions, memory layout, and data structure
mapping between C and Ada SPARK.
"""

from typing import Dict, List, Optional, Tuple, Any, Callable
from dataclasses import dataclass, field
import logging
import ctypes
import struct

from angr import Project, SimState
from angr.sim_type import SimType, SimTypeInt, SimTypePointer, SimTypeStruct, SimTypeArray

from .memory_layout import MemoryLayoutExtractor, TypeInfo, FieldInfo

logger = logging.getLogger(__name__)


@dataclass
class ABIMapping:
    """Mapping between C and SPARK types/ABIs."""
    c_type: str
    spark_type: str
    size: int
    alignment: int
    conversion_function: Optional[Callable] = None


@dataclass
class FunctionMapping:
    """Mapping between C and SPARK functions."""
    c_name: str
    spark_name: str
    c_address: int
    spark_address: int
    parameter_mapping: List[Tuple[int, int]]  # (c_param_idx, spark_param_idx)
    return_type_mapping: Optional[ABIMapping] = None


class SPARKABIHandler:
    """
    Handles SPARK-specific ABI considerations for comparative symbolic execution.
    
    This class provides:
    - Type mapping between C and SPARK
    - Calling convention handling
    - Memory layout synchronization
    - Function parameter and return value mapping
    """
    
    def __init__(
        self,
        c_binary_path: str,
        spark_binary_path: str
    ):
        """
        Initialize the SPARK ABI handler.
        
        Args:
            c_binary_path: Path to the C binary
            spark_binary_path: Path to the SPARK binary
        """
        self.c_binary_path = c_binary_path
        self.spark_binary_path = spark_binary_path
        
        # Memory layout extractors
        self.c_layout = MemoryLayoutExtractor(c_binary_path)
        self.spark_layout = MemoryLayoutExtractor(spark_binary_path)
        
        # Type mappings
        self.type_mappings: Dict[str, ABIMapping] = {}
        self.function_mappings: Dict[str, FunctionMapping] = {}
        
        # Initialize standard type mappings
        self._initialize_standard_mappings()
        
        # Build function mappings
        self._build_function_mappings()
    
    def _initialize_standard_mappings(self):
        """Initialize standard type mappings between C and SPARK."""
        # Basic integer types
        self.type_mappings['int'] = ABIMapping('int', 'Integer', 4, 4)
        self.type_mappings['unsigned int'] = ABIMapping('unsigned int', 'Natural', 4, 4)
        self.type_mappings['long'] = ABIMapping('long', 'Long_Integer', 8, 8)
        self.type_mappings['unsigned long'] = ABIMapping('unsigned long', 'Long_Natural', 8, 8)
        self.type_mappings['short'] = ABIMapping('short', 'Short_Integer', 2, 2)
        self.type_mappings['unsigned short'] = ABIMapping('unsigned short', 'Short_Natural', 2, 2)
        self.type_mappings['char'] = ABIMapping('char', 'Character', 1, 1)
        self.type_mappings['signed char'] = ABIMapping('signed char', 'Character', 1, 1)
        self.type_mappings['unsigned char'] = ABIMapping('unsigned char', 'Character', 1, 1)
        
        # Floating point types
        self.type_mappings['float'] = ABIMapping('float', 'Float', 4, 4)
        self.type_mappings['double'] = ABIMapping('double', 'Long_Float', 8, 8)
        
        # Pointer types
        self.type_mappings['void*'] = ABIMapping('void*', 'System.Address', 8, 8)
        self.type_mappings['int*'] = ABIMapping('int*', 'access Integer', 8, 8)
        
        # Boolean
        self.type_mappings['bool'] = ABIMapping('bool', 'Boolean', 1, 1)
        self.type_mappings['_Bool'] = ABIMapping('_Bool', 'Boolean', 1, 1)
    
    def _build_function_mappings(self):
        """Build mappings between C and SPARK functions."""
        # Get all functions from both binaries
        c_functions = self.c_layout.get_all_functions()
        spark_functions = self.spark_layout.get_all_functions()
        
        # Simple name-based matching (can be enhanced with signature matching)
        for c_name, c_func in c_functions.items():
            # Try exact name match
            if c_name in spark_functions:
                spark_func = spark_functions[c_name]
                self.function_mappings[c_name] = FunctionMapping(
                    c_name=c_name,
                    spark_name=c_name,
                    c_address=c_func.address,
                    spark_address=spark_func.address,
                    parameter_mapping=[(i, i) for i in range(len(c_func.parameters))],
                    return_type_mapping=self._find_type_mapping(c_func.return_type, spark_func.return_type)
                )
            
            # Try with _ prefix (common in SPARK)
            spark_name = f"_{c_name}"
            if spark_name in spark_functions:
                spark_func = spark_functions[spark_name]
                self.function_mappings[c_name] = FunctionMapping(
                    c_name=c_name,
                    spark_name=spark_name,
                    c_address=c_func.address,
                    spark_address=spark_func.address,
                    parameter_mapping=[(i, i) for i in range(len(c_func.parameters))],
                    return_type_mapping=self._find_type_mapping(c_func.return_type, spark_func.return_type)
                )
    
    def _find_type_mapping(self, c_type: str, spark_type: str) -> Optional[ABIMapping]:
        """Find a type mapping between C and SPARK types."""
        # Direct lookup
        if c_type in self.type_mappings:
            mapping = self.type_mappings[c_type]
            if mapping.spark_type == spark_type:
                return mapping
        
        # Reverse lookup
        for mapping in self.type_mappings.values():
            if mapping.c_type == c_type and mapping.spark_type == spark_type:
                return mapping
        
        return None
    
    def get_type_mapping(self, type_name: str) -> Optional[ABIMapping]:
        """Get the type mapping for a given type name."""
        return self.type_mappings.get(type_name)
    
    def get_function_mapping(self, func_name: str) -> Optional[FunctionMapping]:
        """Get the function mapping for a given function name."""
        return self.function_mappings.get(func_name)
    
    def get_calling_convention(self, func_name: str, is_c: bool = True) -> str:
        """
        Get the calling convention for a function.
        
        Args:
            func_name: Name of the function
            is_c: True for C function, False for SPARK function
            
        Returns:
            Calling convention name
        """
        if is_c:
            func_info = self.c_layout.get_function_info(func_name)
        else:
            func_info = self.spark_layout.get_function_info(func_name)
        
        if func_info:
            return func_info.calling_convention
        return "C"  # Default to C calling convention
    
    def get_parameter_location(
        self,
        func_name: str,
        param_index: int,
        is_c: bool = True
    ) -> str:
        """
        Get the location (register or stack) of a function parameter.
        
        Args:
            func_name: Name of the function
            param_index: Index of the parameter (0-based)
            is_c: True for C function, False for SPARK function
            
        Returns:
            Location description (e.g., 'rdi', 'rsi', 'stack+8')
        """
        # Standard x86_64 calling convention (System V AMD64 ABI)
        # First 6 integer/pointer args: rdi, rsi, rdx, rcx, r8, r9
        # First 8 floating point args: xmm0-xmm7
        # Additional args on stack
        
        if is_c:
            func_info = self.c_layout.get_function_info(func_name)
        else:
            func_info = self.spark_layout.get_function_info(func_name)
        
        if not func_info or param_index >= len(func_info.parameters):
            return f"stack+{param_index * 8}"
        
        param_name, param_type = func_info.parameters[param_index]
        
        # Check if it's a floating point type
        is_float = param_type in ['float', 'double', 'Long_Float']
        
        if is_float:
            if param_index < 8:
                return f"xmm{param_index}"
            else:
                return f"stack+{(param_index - 8) * 16}"
        else:
            if param_index < 6:
                registers = ['rdi', 'rsi', 'rdx', 'rcx', 'r8', 'r9']
                return registers[param_index]
            else:
                return f"stack+{(param_index - 6) * 8}"
    
    def get_return_location(
        self,
        func_name: str,
        is_c: bool = True
    ) -> str:
        """
        Get the location of the return value.
        
        Args:
            func_name: Name of the function
            is_c: True for C function, False for SPARK function
            
        Returns:
            Location description (e.g., 'rax', 'xmm0', 'stack')
        """
        if is_c:
            func_info = self.c_layout.get_function_info(func_name)
        else:
            func_info = self.spark_layout.get_function_info(func_name)
        
        if not func_info:
            return "rax"  # Default for integer return
        
        return_type = func_info.return_type
        
        # Check if it's a floating point type
        if return_type in ['float', 'double', 'Long_Float']:
            return "xmm0"
        
        # Check if it's a struct/record (returned via pointer in rax)
        if return_type in self.spark_layout.get_all_types():
            type_info = self.spark_layout.get_type_info(return_type)
            if type_info and type_info.kind == 'record':
                return "rax"  # Pointer to struct
        
        return "rax"  # Default for integer/pointer return
    
    def get_memory_layout_differences(
        self,
        type_name: str
    ) -> Dict[str, Any]:
        """
        Get differences in memory layout between C and SPARK for a type.
        
        Args:
            type_name: Name of the type to compare
            
        Returns:
            Dictionary describing layout differences
        """
        c_type = self.c_layout.get_type_info(type_name)
        spark_type = self.spark_layout.get_type_info(type_name)
        
        differences = {
            'type_name': type_name,
            'c_size': c_type.size if c_type else None,
            'spark_size': spark_type.size if spark_type else None,
            'size_difference': (c_type.size - spark_type.size) if c_type and spark_type else None,
            'field_differences': []
        }
        
        if c_type and spark_type and c_type.kind == 'record' and spark_type.kind == 'record':
            # Compare field offsets
            c_fields = {f.name: f for f in c_type.fields}
            spark_fields = {f.name: f for f in spark_type.fields}
            
            all_field_names = set(c_fields.keys()) | set(spark_fields.keys())
            
            for field_name in all_field_names:
                c_field = c_fields.get(field_name)
                spark_field = spark_fields.get(field_name)
                
                if c_field and spark_field:
                    if c_field.offset != spark_field.offset:
                        differences['field_differences'].append({
                            'field': field_name,
                            'c_offset': c_field.offset,
                            'spark_offset': spark_field.offset,
                            'offset_difference': c_field.offset - spark_field.offset
                        })
                elif c_field:
                    differences['field_differences'].append({
                        'field': field_name,
                        'c_offset': c_field.offset,
                        'spark_offset': None,
                        'note': 'Field missing in SPARK'
                    })
                else:
                    differences['field_differences'].append({
                        'field': field_name,
                        'c_offset': None,
                        'spark_offset': spark_field.offset,
                        'note': 'Field missing in C'
                    })
        
        return differences
    
    def create_angr_type(self, type_name: str, is_c: bool = True) -> Optional[SimType]:
        """
        Create an angr SimType from a type name.
        
        Args:
            type_name: Name of the type
            is_c: True for C type, False for SPARK type
            
        Returns:
            angr SimType object
        """
        layout = self.c_layout if is_c else self.spark_layout
        type_info = layout.get_type_info(type_name)
        
        if not type_info:
            return None
        
        if type_info.kind == 'base':
            # Map size to appropriate SimType
            if type_info.size == 1:
                return SimTypeInt(8, signed=type_info.is_signed)
            elif type_info.size == 2:
                return SimTypeInt(16, signed=type_info.is_signed)
            elif type_info.size == 4:
                return SimTypeInt(32, signed=type_info.is_signed)
            elif type_info.size == 8:
                return SimTypeInt(64, signed=type_info.is_signed)
        
        elif type_info.kind == 'pointer':
            return SimTypePointer(64)  # 64-bit pointers
        
        elif type_info.kind == 'record':
            # Create a struct type
            fields = {}
            for field in type_info.fields:
                field_type = self.create_angr_type(field.type_name, is_c)
                if field_type:
                    fields[field.name] = (field.offset, field_type)
            
            if fields:
                return SimTypeStruct(fields, size=type_info.size)
        
        elif type_info.kind == 'array':
            element_type = self.create_angr_type(type_info.array_element_type, is_c)
            if element_type and type_info.array_length:
                return SimTypeArray(element_type, type_info.array_length)
        
        return None
    
    def setup_angr_state_with_abi(
        self,
        project: Project,
        state: SimState,
        func_name: str,
        args: List[int]
    ) -> SimState:
        """
        Set up an angr state with proper ABI calling convention for a function.
        
        Args:
            project: angr project
            state: Initial state to modify
            func_name: Name of the function to call
            args: List of concrete argument values
            
        Returns:
            Modified state ready for function call
        """
        func_info = self.c_layout.get_function_info(func_name)
        if not func_info:
            logger.warning(f"Function {func_name} not found in C layout")
            return state
        
        # Set up registers based on calling convention
        for i, arg in enumerate(args):
            if i < len(func_info.parameters):
                param_name, param_type = func_info.parameters[i]
                location = self.get_parameter_location(func_name, i, True)
                
                if location.startswith('r'):  # Register
                    reg_name = location
                    state.registers.store(reg_name, arg)
                elif location.startswith('xmm'):  # XMM register
                    # For simplicity, we'll store as integer in general register
                    reg_name = location.replace('xmm', 'r')
                    state.registers.store(reg_name, arg)
        
        # Set up stack for additional arguments
        stack_addr = state.registers.rsp - 8
        for i, arg in enumerate(args):
            if i >= 6:  # More than 6 arguments go on stack
                offset = (i - 6) * 8
                state.memory.store(stack_addr - offset, arg)
        
        # Adjust stack pointer
        extra_args = max(0, len(args) - 6)
        state.registers.rsp = stack_addr - (extra_args * 8)
        
        return state
    
    def synchronize_memory_layout(
        self,
        c_state: SimState,
        spark_state: SimState,
        type_name: str,
        c_addr: int,
        spark_addr: int
    ) -> bool:
        """
        Synchronize memory layout between C and SPARK states for a given type.
        
        This copies data from one state to another, handling layout differences.
        
        Args:
            c_state: C binary state
            spark_state: SPARK binary state
            type_name: Name of the type
            c_addr: Address in C state
            spark_addr: Address in SPARK state
            
        Returns:
            True if synchronization was successful
        """
        c_type = self.c_layout.get_type_info(type_name)
        spark_type = self.spark_layout.get_type_info(type_name)
        
        if not c_type or not spark_type:
            logger.error(f"Type {type_name} not found in one or both layouts")
            return False
        
        if c_type.kind != spark_type.kind:
            logger.error(f"Type kind mismatch for {type_name}")
            return False
        
        if c_type.kind == 'record':
            # Copy each field, handling offset differences
            for c_field in c_type.fields:
                # Find corresponding SPARK field
                spark_field = None
                for sf in spark_type.fields:
                    if sf.name == c_field.name:
                        spark_field = sf
                        break
                
                if not spark_field:
                    continue
                
                # Read from C state
                try:
                    c_value = c_state.memory.load(c_addr + c_field.offset, c_field.size)
                    # Write to SPARK state at its offset
                    spark_state.memory.store(spark_addr + spark_field.offset, c_value)
                except Exception as e:
                    logger.debug(f"Failed to sync field {c_field.name}: {e}")
        
        elif c_type.kind == 'base':
            # Direct copy
            size = min(c_type.size, spark_type.size)
            try:
                c_value = c_state.memory.load(c_addr, size)
                spark_state.memory.store(spark_addr, c_value)
            except Exception as e:
                logger.debug(f"Failed to sync base type {type_name}: {e}")
        
        return True
