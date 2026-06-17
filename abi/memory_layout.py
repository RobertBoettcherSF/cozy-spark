"""
Memory Layout Extractor for SPARK Binaries

Extracts type information, field offsets, and memory layout from DWARF debug data
in GNAT/SPARK compiled binaries.
"""

from typing import Dict, List, Optional, Tuple, Any
from dataclasses import dataclass, field
import logging
import struct

import dwarfgrammar
from elftools.elf.elffile import ELFFile
from elftools.dwarf.descriptions import describe_DWARF_expr
from elftools.dwarf.lineprogram import LineProgram

logger = logging.getLogger(__name__)


@dataclass
class FieldInfo:
    """Information about a field in a record/type."""
    name: str
    offset: int  # Offset in bytes from start of parent type
    size: int    # Size in bytes
    type_name: str
    type_id: Optional[int] = None


@dataclass
class TypeInfo:
    """Information about a type from DWARF debug data."""
    name: str
    size: int
    kind: str  # 'record', 'array', 'pointer', 'base', etc.
    fields: List[FieldInfo] = field(default_factory=list)
    array_element_type: Optional[str] = None
    array_length: Optional[int] = None
    is_signed: bool = False
    
    def __str__(self):
        if self.kind == 'record':
            field_strs = [f"    {f.name}: {f.type_name} (offset={f.offset}, size={f.size})" 
                          for f in self.fields]
            return f"Type {self.name} (size={self.size}, {self.kind}):\n" + "\n".join(field_strs)
        elif self.kind == 'array':
            return f"Type {self.name} (size={self.size}, array[{self.array_length}] of {self.array_element_type})"
        else:
            return f"Type {self.name} (size={self.size}, {self.kind})"


@dataclass
class FunctionInfo:
    """Information about a function from DWARF debug data."""
    name: str
    address: int
    size: int
    return_type: str
    parameters: List[Tuple[str, str]]  # (name, type)
    calling_convention: str = "C"
    
    def __str__(self):
        params = ", ".join([f"{name}: {type_}" for name, type_ in self.parameters])
        return f"Function {self.name} at 0x{self.address:x} -> {self.return_type}({params})"


class MemoryLayoutExtractor:
    """
    Extracts memory layout information from DWARF debug data in SPARK binaries.
    
    This class parses DWARF information to provide:
    - Type sizes and field offsets for records (structs)
    - Array dimensions and element types
    - Function signatures and calling conventions
    - Global variable locations
    """
    
    def __init__(self, binary_path: str):
        """
        Initialize the memory layout extractor.
        
        Args:
            binary_path: Path to the binary file
        """
        self.binary_path = binary_path
        self.types: Dict[str, TypeInfo] = {}
        self.functions: Dict[str, FunctionInfo] = {}
        self.globals: Dict[str, Tuple[int, str]] = {}  # name -> (address, type)
        self._dwarf = None
        self._elf = None
        
        # Parse the binary
        self._parse_binary()
    
    def _parse_binary(self):
        """Parse the binary and extract DWARF information."""
        try:
            with open(self.binary_path, 'rb') as f:
                self._elf = ELFFile(f)
                
                # Check if DWARF is present
                if not self._elf.has_dwarf_info():
                    logger.warning(f"No DWARF debug info found in {self.binary_path}")
                    return
                
                # Parse DWARF
                self._dwarf = self._elf.get_dwarf_info()
                self._parse_dwarf()
                
        except Exception as e:
            logger.error(f"Failed to parse binary {self.binary_path}: {e}")
    
    def _parse_dwarf(self):
        """Parse DWARF debug information."""
        if not self._dwarf:
            return
        
        # Iterate through all DIEs (Debugging Information Entries)
        for CU in self._dwarf.iter_CUs():
            self._parse_compilation_unit(CU)
    
    def _parse_compilation_unit(self, CU):
        """Parse a single compilation unit."""
        # Get the top-level DIE
        top_die = CU.get_top_DIE()
        
        # Recursively parse all DIEs
        self._parse_die(top_die, CU)
    
    def _parse_die(self, die, CU):
        """Recursively parse a DIE (Debugging Information Entry)."""
        tag = die.tag
        
        if tag == 'DW_TAG_structure_type' or tag == 'DW_TAG_class_type':
            self._parse_record_type(die, CU)
        elif tag == 'DW_TAG_array_type':
            self._parse_array_type(die, CU)
        elif tag == 'DW_TAG_pointer_type':
            self._parse_pointer_type(die, CU)
        elif tag == 'DW_TAG_base_type':
            self._parse_base_type(die, CU)
        elif tag == 'DW_TAG_subprogram':
            self._parse_function(die, CU)
        elif tag == 'DW_TAG_variable':
            self._parse_variable(die, CU)
        elif tag == 'DW_TAG_typedef':
            self._parse_typedef(die, CU)
        
        # Recurse into children
        for child in die.iter_children():
            self._parse_die(child, CU)
    
    def _parse_record_type(self, die, CU):
        """Parse a record/struct type."""
        name = die.get_name() or f"anonymous_{id(die)}"
        size = self._get_attribute_value(die, 'DW_AT_byte_size')
        
        if size is None:
            size = 0
        
        type_info = TypeInfo(
            name=name,
            size=size,
            kind='record'
        )
        
        # Parse fields
        for child in die.iter_children():
            if child.tag == 'DW_TAG_member':
                field = self._parse_field(child, CU)
                if field:
                    type_info.fields.append(field)
        
        # Sort fields by offset
        type_info.fields.sort(key=lambda f: f.offset)
        
        self.types[name] = type_info
        logger.debug(f"Parsed record type: {type_info}")
    
    def _parse_field(self, die, CU) -> Optional[FieldInfo]:
        """Parse a field/member of a record."""
        name = die.get_name() or f"field_{id(die)}"
        
        # Get type
        type_die = die.get_DIE_from_attribute('DW_AT_type')
        type_name = type_die.get_name() if type_die else "unknown"
        type_id = self._get_attribute_value(die, 'DW_AT_type')
        
        # Get offset
        offset = self._get_attribute_value(die, 'DW_AT_data_member_location')
        if offset is None:
            # Try to get it from the type's size
            type_info = self.types.get(type_name)
            if type_info:
                offset = 0  # Default to 0 if we can't find it
            else:
                logger.warning(f"Could not determine offset for field {name}")
                return None
        
        # Get size from type
        type_info = self.types.get(type_name)
        size = type_info.size if type_info else 4  # Default to 4 bytes
        
        return FieldInfo(
            name=name,
            offset=offset,
            size=size,
            type_name=type_name,
            type_id=type_id
        )
    
    def _parse_array_type(self, die, CU):
        """Parse an array type."""
        name = die.get_name() or f"array_{id(die)}"
        size = self._get_attribute_value(die, 'DW_AT_byte_size') or 0
        
        # Get element type
        element_type_die = die.get_DIE_from_attribute('DW_AT_type')
        element_type_name = element_type_die.get_name() if element_type_die else "unknown"
        
        # Get array length
        length = None
        for child in die.iter_children():
            if child.tag == 'DW_TAG_subrange_type':
                length = self._get_attribute_value(child, 'DW_AT_upper_bound')
                if length is not None:
                    # DWARF upper bound is inclusive, so add 1
                    length = length + 1
                    break
        
        type_info = TypeInfo(
            name=name,
            size=size,
            kind='array',
            array_element_type=element_type_name,
            array_length=length
        )
        
        self.types[name] = type_info
        logger.debug(f"Parsed array type: {type_info}")
    
    def _parse_pointer_type(self, die, CU):
        """Parse a pointer type."""
        name = die.get_name() or f"pointer_{id(die)}"
        size = self._get_attribute_value(die, 'DW_AT_byte_size') or 8  # Default to 8 bytes (64-bit)
        
        # Get pointed-to type
        target_type_die = die.get_DIE_from_attribute('DW_AT_type')
        target_type_name = target_type_die.get_name() if target_type_die else "void"
        
        type_info = TypeInfo(
            name=name,
            size=size,
            kind='pointer'
        )
        
        self.types[name] = type_info
        logger.debug(f"Parsed pointer type: {name} -> {target_type_name}")
    
    def _parse_base_type(self, die, CU):
        """Parse a base type (int, float, etc.)."""
        name = die.get_name() or f"base_{id(die)}"
        size = self._get_attribute_value(die, 'DW_AT_byte_size') or 0
        
        # Check if signed
        encoding = self._get_attribute_value(die, 'DW_AT_encoding')
        is_signed = encoding in ['DW_ATE_signed', 'DW_ATE_signed_char']
        
        type_info = TypeInfo(
            name=name,
            size=size,
            kind='base',
            is_signed=is_signed
        )
        
        self.types[name] = type_info
        logger.debug(f"Parsed base type: {type_info}")
    
    def _parse_function(self, die, CU):
        """Parse a function/subprogram."""
        name = die.get_name() or f"function_{id(die)}"
        address = self._get_attribute_value(die, 'DW_AT_low_pc')
        size = self._get_attribute_value(die, 'DW_AT_high_pc')
        
        if address is None:
            return
        
        if size is not None and isinstance(size, int):
            size = size - address  # High PC is exclusive
        else:
            size = 0
        
        # Get return type
        return_type_die = die.get_DIE_from_attribute('DW_AT_type')
        return_type_name = return_type_die.get_name() if return_type_die else "void"
        
        # Parse parameters
        parameters = []
        for child in die.iter_children():
            if child.tag == 'DW_TAG_formal_parameter':
                param_name = child.get_name() or f"param_{len(parameters)}"
                param_type_die = child.get_DIE_from_attribute('DW_AT_type')
                param_type_name = param_type_die.get_name() if param_type_die else "unknown"
                parameters.append((param_name, param_type_name))
        
        # Check calling convention
        calling_convention = "C"
        if die.has_attribute('DW_AT_calling_convention'):
            cc = self._get_attribute_value(die, 'DW_AT_calling_convention')
            if cc == 'DW_CC_program':
                calling_convention = "program"
            elif cc == 'DW_CC_nocall':
                calling_convention = "nocall"
        
        func_info = FunctionInfo(
            name=name,
            address=address,
            size=size,
            return_type=return_type_name,
            parameters=parameters,
            calling_convention=calling_convention
        )
        
        self.functions[name] = func_info
        logger.debug(f"Parsed function: {func_info}")
    
    def _parse_variable(self, die, CU):
        """Parse a global or local variable."""
        name = die.get_name()
        if not name:
            return
        
        # Get address
        address = None
        if die.has_attribute('DW_AT_location'):
            loc = die.get_attribute_value('DW_AT_location')
            if isinstance(loc, list) and len(loc) > 0:
                # Simple address expression
                if loc[0].op == 'DW_OP_addr':
                    address = loc[0].args[0]
        
        # Get type
        type_die = die.get_DIE_from_attribute('DW_AT_type')
        type_name = type_die.get_name() if type_die else "unknown"
        
        if address is not None:
            self.globals[name] = (address, type_name)
            logger.debug(f"Parsed global variable: {name} at 0x{address:x} : {type_name}")
    
    def _parse_typedef(self, die, CU):
        """Parse a typedef."""
        name = die.get_name()
        if not name:
            return
        
        # Get the underlying type
        type_die = die.get_DIE_from_attribute('DW_AT_type')
        if type_die:
            type_name = type_die.get_name() if type_die else "unknown"
            # Copy the type info
            if type_name in self.types:
                self.types[name] = self.types[type_name]
    
    def _get_attribute_value(self, die, attr_name: str):
        """Get the value of a DWARF attribute."""
        if not die.has_attribute(attr_name):
            return None
        
        attr = die.get_attribute(attr_name)
        
        # Handle different attribute value types
        if attr.value is None:
            return None
        
        if isinstance(attr.value, int):
            return attr.value
        elif isinstance(attr.value, bytes):
            # Try to interpret as integer
            try:
                return int.from_bytes(attr.value, byteorder='little')
            except:
                return None
        elif isinstance(attr.value, list):
            # Location expression or other complex form
            return attr.value
        else:
            return attr.value
    
    def get_type_info(self, type_name: str) -> Optional[TypeInfo]:
        """Get type information by name."""
        return self.types.get(type_name)
    
    def get_function_info(self, func_name: str) -> Optional[FunctionInfo]:
        """Get function information by name."""
        return self.functions.get(func_name)
    
    def get_global_address(self, var_name: str) -> Optional[int]:
        """Get the address of a global variable."""
        if var_name in self.globals:
            return self.globals[var_name][0]
        return None
    
    def get_field_offset(self, type_name: str, field_name: str) -> Optional[int]:
        """Get the offset of a field within a type."""
        type_info = self.types.get(type_name)
        if type_info and type_info.kind == 'record':
            for field in type_info.fields:
                if field.name == field_name:
                    return field.offset
        return None
    
    def get_type_size(self, type_name: str) -> Optional[int]:
        """Get the size of a type in bytes."""
        type_info = self.types.get(type_name)
        return type_info.size if type_info else None
    
    def get_all_types(self) -> Dict[str, TypeInfo]:
        """Get all parsed type information."""
        return self.types.copy()
    
    def get_all_functions(self) -> Dict[str, FunctionInfo]:
        """Get all parsed function information."""
        return self.functions.copy()
    
    def print_summary(self):
        """Print a summary of extracted information."""
        print(f"Memory Layout Summary for {self.binary_path}:")
        print(f"  Types: {len(self.types)}")
        print(f"  Functions: {len(self.functions)}")
        print(f"  Globals: {len(self.globals)}")
        
        print("\nTypes:")
        for name, type_info in self.types.items():
            print(f"  {type_info}")
        
        print("\nFunctions:")
        for name, func_info in self.functions.items():
            print(f"  {func_info}")
        
        print("\nGlobals:")
        for name, (addr, type_name) in self.globals.items():
            print(f"  {name}: 0x{addr:x} : {type_name}")
