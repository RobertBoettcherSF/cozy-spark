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
