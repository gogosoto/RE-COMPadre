/* Test program with answers we know because we wrote it. Built by build.py with zig cc. */
#ifdef _WIN32
#include <windows.h>
#define EXPORT __declspec(dllexport)
#else
#include <unistd.h>
#include <time.h>
#define EXPORT __attribute__((visibility("default")))
#define Sleep(ms) usleep(ms)
#define GetTickCount() ((int)clock())
#endif
#ifndef PLAIN
#include <immintrin.h>
#endif
#define API EXPORT __attribute__((noinline))
#define DATA EXPORT

DATA unsigned char g_zero_block[8192];               /* zero-filled: no bytes in the file */
DATA int g_zero_counter;                           /* zero-filled */
DATA int g_initialised = 0x11223344;               /* file-backed */
DATA const unsigned char k_params[16] = {1,0,0,0, 0,1,0,0, 2,0,0,0, 0,0x40,0x10,0};

API int leaf_add(int a, int b) { return a + b; }

#ifndef PLAIN
/* one 16-byte vector write into zero-filled memory: a decompiler without AVX shows nothing here */
API void vector_write(void) { _mm_storeu_si128((__m128i *)g_zero_block, _mm_loadu_si128((const __m128i *)k_params)); }
#endif

#ifdef V2
#define FACTOR 5                                  /* the "update": one constant changed */
API int brand_new(int a) { for (int i = 0; i < 9; i++) a = a * 31 + i; return a ^ g_initialised; }
#else
#define FACTOR 3
#endif
API int calls_leaf(int x) { g_zero_counter += x; return leaf_add(x, 7) * FACTOR; }
API int calls_calls_leaf(int x) { return calls_leaf(x + 1) + 1; }
API void only_sleep_caller(void) { Sleep(1234); }

/* the import pointer is loaded once and called through a register */
API int register_calls(int n) { int s = 0; for (int i = 0; i < n; i++) s += (int)GetTickCount() ^ (int)GetTickCount(); return s; }

#ifndef PLAIN
/* the vector compare decides the branch */
API int vector_logic(const float *a, const float *b) {
    __m256 d = _mm256_cmp_ps(_mm256_loadu_ps(a), _mm256_loadu_ps(b), _CMP_LT_OQ);
    return _mm256_movemask_ps(d) == 0xff ? calls_leaf(1) : leaf_add(2, 3);
}
#endif

/* a function and two rewrites of it: one right, one wrong only when a is 0x80000000 or more */
API unsigned mix(unsigned a, unsigned b) { a ^= b; a = (a << 5) | (a >> 27); return a + 0x9E3779B9u; }
API unsigned mix_good(unsigned a, unsigned b) { unsigned x = a ^ b, hi = x >> 27; return x * 32 + hi + 0x9E3779B9u; }
API unsigned mix_bad(unsigned a, unsigned b) { int x = (int)(a ^ b); return (unsigned)x * 32 + (unsigned)(x >> 27) + 0x9E3779B9u; }
API void fill(unsigned char *p, int v) { for (int i = 0; i < 16; i++) p[i] = (unsigned char)(v + i); }
API void fill_off_by_one(unsigned char *p, int v) { for (int i = 0; i < 15; i++) p[i] = (unsigned char)(v + i); }

/* the address of a table is kept in a register; every use after that goes through the register */
DATA int g_state[2048];
API int through_register(int n) { int *p = g_state; Sleep(0); p[2] = n; Sleep(1); return p[3] + p[2]; }

/* compares two floats */
API int float_logic(float a) { return a > 1.5f ? 10 : 20; }

typedef int (*op)(int);
DATA const op g_table[3] = {calls_leaf, calls_calls_leaf, register_calls};
API int through_table(int i, int v) { return g_table[i % 3](v); }
API const char *text_user(void) { return "recompadre-known-string"; }
#ifdef PLAIN
int main(int c, char **v) { only_sleep_caller(); return through_table(c, 3) + g_initialised; }
#else
int main(int c, char **v) { float f[8] = {0}; vector_write(); only_sleep_caller(); return through_table(c, 3) + vector_logic(f, f) + text_user()[0] + g_initialised; }
#endif
