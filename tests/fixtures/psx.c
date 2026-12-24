/* A PlayStation 1 program with answers we know because we wrote it. Built for MIPS I by psxbuild.py, with no libraries.
   psx.s holds its start code and what a modern compiler does not write: gp data, a jump table, the 3D maths unit, a system call. */
#define API __attribute__((noinline))

int g_counter;                                         /* zero-filled: no bytes in the file */
int g_value = 0x11223344;
const int k_table[4] = {10, 20, 30, 40};
char g_buffer[64];

API int leaf_add(int a, int b) { return a + b; }
API int calls_leaf(int a) { g_counter += a; return leaf_add(a, 7) * 3; }
API int calls_calls_leaf(int a) { return calls_leaf(a) + calls_leaf(a + 1); }
API int reads_value(void) { return g_value; }
API void writes_value(int v) { g_value = v; }
API const char *text_user(void) { return "psx-known-string"; }
/* the address of g_value is worked out once, above the loop, and used inside it */
API int loop_sum(int n) { int s = 0; for (int i = 0; i < n; i++) { s += k_table[i & 3] + g_value; g_counter++; } return s; }
/* the same register holds two different addresses, depending on the path */
API int two_paths(int c) { volatile int *p = c ? &g_value : &g_counter; return *p + 1; }
API int tail(int a) { return leaf_add(a, 1); }
int (*const g_funcs[3])(int) = {calls_leaf, calls_calls_leaf, tail};
API int through_table(int i, int x) { return g_funcs[(unsigned)i % 3](x); }
API int pick(int i) { switch (i) { case 0: return 11; case 1: return 22; case 2: return 37; case 3: return 41; case 4: return 59; case 5: return 67; default: return -1; } }
API int scale(int x) { return x * 3 / 2; }                                    /* the console has no unit for decimal numbers */
API void fill(char *p, int n, int v) { for (int i = 0; i < n; i++) p[i] = (char)(v + i); }
API int mix(int a, int b) { return (a ^ (b << 3)) + (int)((unsigned)a >> 5) - b; }
API int mix_bad(int a, int b) { return (a ^ (b << 3)) + (a >> 5) - b; }       /* differs when a is negative */
API void spin(void) { for (;;) g_counter++; }

void c_main(void) {
    fill(g_buffer, 8, 1);
    writes_value(calls_calls_leaf(1) + through_table(1, 2) + loop_sum(3) + pick(2) + two_paths(1) + scale(2) + mix(1, 2) + mix_bad(1, 2) + reads_value() + (text_user()[0] != 0) + tail(2));
    spin();
}
