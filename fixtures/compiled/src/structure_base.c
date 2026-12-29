#include <stdio.h>

static int helper(int x) { return x * 3; }

int main(void) {
    printf("%s %d\n", __FILE__, helper(2));
    return 0;
}
