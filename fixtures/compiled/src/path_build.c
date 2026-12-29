#include <stdio.h>

/* Same source is compiled in two different directories for the
   PATH_LEAK + BUILD_ID_OR_UUID_DIFF fixture. */
static int helper(int x) { return x * 3; }

int main(void) {
    printf("%s %d\n", __FILE__, helper(2));
    return 0;
}
