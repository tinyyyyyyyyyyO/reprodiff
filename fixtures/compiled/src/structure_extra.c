#include <stdio.h>

static int helper(int x) { return x * 3; }

/* Added in structure_extra.c for BINARY_STRUCTURE_DIFF. */
int extra_symbol(int x) { return x + 1; }

int main(void) {
    printf("%s %d\n", __FILE__, helper(2) + extra_symbol(0) * 0);
    return 0;
}
