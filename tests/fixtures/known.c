/* Test program with answers we know because we wrote it. Built by build.py with zig cc. */
#include <windows.h>
#include <immintrin.h>
#define API __declspec(dllexport) __attribute__((noinline))
#define DATA __declspec(dllexport)

DATA unsigned char g_zero_block[8192];               /* zero-filled: no bytes in the file */
DATA int g_zero_counter;                           /* zero-filled */
DATA int g_initialised = 0x11223344;               /* file-backed */
DATA const unsigned char k_params[16] = {1,0,0,0, 0,1,0,0, 2,0,0,0, 0,0x40,0x10,0};

API int leaf_add(int a, int b) { return a + b; }

/* one 16-byte vector write into zero-filled memory: a decompiler without AVX shows nothing here */
API void vector_write(void) { _mm_storeu_si128((__m128i *)g_zero_block, _mm_loadu_si128((const __m128i *)k_params)); }

API int calls_leaf(int x) { g_zero_counter += x; return leaf_add(x, 7) * 3; }
API int calls_calls_leaf(int x) { return calls_leaf(x + 1) + 1; }
API void only_sleep_caller(void) { Sleep(1234); }

/* the import pointer is loaded once and called through a register */
API int register_calls(int n) { int s = 0; for (int i = 0; i < n; i++) s += (int)GetTickCount() ^ (int)GetTickCount(); return s; }

/* the vector compare decides the branch */
API int vector_logic(const float *a, const float *b) {
    __m256 d = _mm256_cmp_ps(_mm256_loadu_ps(a), _mm256_loadu_ps(b), _CMP_LT_OQ);
    return _mm256_movemask_ps(d) == 0xff ? calls_leaf(1) : leaf_add(2, 3);
}

typedef int (*op)(int);
DATA const op g_table[3] = {calls_leaf, calls_calls_leaf, register_calls};
API int through_table(int i, int v) { return g_table[i % 3](v); }
API const char *text_user(void) { return "recompadre-known-string"; }
int main(int c, char **v) { float f[8] = {0}; vector_write(); only_sleep_caller(); return through_table(c, 3) + vector_logic(f, f) + text_user()[0] + g_initialised; }
