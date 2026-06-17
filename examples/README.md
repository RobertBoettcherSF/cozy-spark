# Cozy-Spark Examples

This directory contains example C and Ada SPARK code that can be used to test the Cozy-Spark framework.

## Example 1: Simple Arithmetic Function

### C Version (`simple_math.c`)
```c
#include <stdint.h>

int32_t add_numbers(int32_t a, int32_t b) {
    return a + b;
}

int32_t multiply_numbers(int32_t a, int32_t b) {
    return a * b;
}

int main(int argc, char *argv[]) {
    // Read input from memory
    int32_t x = *(int32_t *)0x7fffffffe000;
    int32_t y = *(int32_t *)0x7fffffffe004;
    
    int32_t sum = add_numbers(x, y);
    int32_t product = multiply_numbers(x, y);
    
    // Store results
    *(int32_t *)0x7fffffffe008 = sum;
    *(int32_t *)0x7fffffffe00c = product;
    
    return 0;
}
```

### Ada SPARK Version (`simple_math.adb`)
```ada
with Interfaces.C; use Interfaces.C;

procedure Simple_Math is
   type Int32 is range -2**31 .. 2**31-1;
   for Int32'Size use 32;
   
   function Add_Numbers (A, B : Int32) return Int32 is
   begin
      return A + B;
   end Add_Numbers;
   
   function Multiply_Numbers (A, B : Int32) return Int32 is
   begin
      return A * B;
   end Multiply_Numbers;
   
   -- Memory-mapped I/O
   type Memory_Array is array (0 .. 3) of Int32;
   type Memory_Ptr is access all Memory_Array;
   
   -- Address of input/output memory
   Input_Address : constant := 16#7fffffffe000#;
   Output_Address : constant := 16#7fffffffe008#;
   
   function To_Ptr (Addr : Integer) return Memory_Ptr is
     (Memory_Ptr(Integer'To_Address(Addr)));
   
   Input_Mem : Memory_Ptr := To_Ptr(Input_Address);
   Output_Mem : Memory_Ptr := To_Ptr(Output_Address);
   
begin
   declare
      X : Int32 := Input_Mem(0);
      Y : Int32 := Input_Mem(1);
      Sum : Int32 := Add_Numbers(X, Y);
      Product : Int32 := Multiply_Numbers(X, Y);
   begin
      Output_Mem(0) := Sum;
      Output_Mem(1) := Product;
   end;
end Simple_Math;
```

## Example 2: Record/Struct Handling

### C Version (`struct_example.c`)
```c
#include <stdint.h>

typedef struct {
    int32_t x;
    int32_t y;
    int32_t z;
} Point3D;

Point3D create_point(int32_t x, int32_t y, int32_t z) {
    Point3D p;
    p.x = x;
    p.y = y;
    p.z = z;
    return p;
}

int32_t distance_squared(Point3D p) {
    return p.x * p.x + p.y * p.y + p.z * p.z;
}

int main(int argc, char *argv[]) {
    int32_t x = *(int32_t *)0x7fffffffe000;
    int32_t y = *(int32_t *)0x7fffffffe004;
    int32_t z = *(int32_t *)0x7fffffffe008;
    
    Point3D p = create_point(x, y, z);
    int32_t dist_sq = distance_squared(p);
    
    *(int32_t *)0x7fffffffe00c = dist_sq;
    
    return 0;
}
```

### Ada SPARK Version (`struct_example.adb`)
```ada
with Interfaces.C; use Interfaces.C;

procedure Struct_Example is
   type Int32 is range -2**31 .. 2**31-1;
   for Int32'Size use 32;
   
   type Point3D is record
      X, Y, Z : Int32;
   end record;
   for Point3D use record
      X at 0 range 0 .. 31;
      Y at 4 range 0 .. 31;
      Z at 8 range 0 .. 31;
   end record;
   for Point3D'Size use 12;
   
   function Create_Point (X, Y, Z : Int32) return Point3D is
   begin
      return (X, Y, Z);
   end Create_Point;
   
   function Distance_Squared (P : Point3D) return Int32 is
   begin
      return P.X * P.X + P.Y * P.Y + P.Z * P.Z;
   end Distance_Squared;
   
   -- Memory-mapped I/O
   type Int32_Array is array (0 .. 3) of Int32;
   type Int32_Ptr is access all Int32_Array;
   
   Input_Address : constant := 16#7fffffffe000#;
   Output_Address : constant := 16#7fffffffe00c#;
   
   function To_Ptr (Addr : Integer) return Int32_Ptr is
     (Int32_Ptr(Integer'To_Address(Addr)));
   
   Input_Mem : Int32_Ptr := To_Ptr(Input_Address);
   Output_Mem : Int32_Ptr := To_Ptr(Output_Address);
   
begin
   declare
      X : Int32 := Input_Mem(0);
      Y : Int32 := Input_Mem(1);
      Z : Int32 := Input_Mem(2);
      P : Point3D := Create_Point(X, Y, Z);
      Dist_Sq : Int32 := Distance_Squared(P);
   begin
      Output_Mem(0) := Dist_Sq;
   end;
end Struct_Example;
```

## Compilation Instructions

### For C Examples

```bash
# Compile with debug info, no optimization
gcc -g -O0 -fno-omit-frame-pointer -fstack-protector-none simple_math.c -o simple_math
```

### For Ada SPARK Examples

```bash
# Compile with SPARK-specific flags
gnatmake simple_math.adb -o simple_math_spark \
  -gnatX -gnatR -gnatN -g -O0 \
  -fno-inline -fno-strict-aliasing -fstack-protector-none -fno-omit-frame-pointer
```

## Running Cozy-Spark

```bash
# Run comparative analysis
python main.py simple_math simple_math_spark --input-size 8 --max-steps 1000

# Show binary information
python main.py info simple_math_spark --types --functions

# Check compilation flags
python main.py check simple_math_spark --flags -gnatX -gnatR -O0
```

## Expected Results

For the simple arithmetic example, Cozy-Spark should report that the translations are equivalent, with no counterexamples found.

For the struct example, Cozy-Spark should verify that the memory layout and operations are equivalent between the C and SPARK versions.

## Creating Your Own Examples

When creating your own examples:

1. **Memory Layout**: Ensure that data structures have the same layout in both C and SPARK
2. **Function Signatures**: Use compatible function signatures (same parameter types and return types)
3. **Memory Access**: Use explicit memory addresses for input/output to ensure both binaries access the same locations
4. **No Runtime Checks**: Compile SPARK with `-gnatN` to disable runtime checks that could cause path divergence
5. **Debug Information**: Always compile with `-g -gnatR` to provide DWARF debug information for memory layout extraction
