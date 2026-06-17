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
