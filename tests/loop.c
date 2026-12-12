#include <stdio.h>
int f(int n) {            /* loop + if/else */
    int s = 0;
    for (int i = 0; i < n; i++) {
        if (i & 1) s += i; else s -= 1;
    }
    return s;
}
int main(int argc, char **argv) { printf("%d\n", f(argc)); return 0; }
