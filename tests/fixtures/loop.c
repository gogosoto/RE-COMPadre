/* A program with known live behaviour. It reads commands from the file named in argv[1] and runs until told to stop, or for 60 s. */
#ifdef _WIN32
#include <windows.h>
#define API __declspec(dllexport) __attribute__((noinline))
#define DATA __declspec(dllexport)
#define nap(ms) Sleep(ms)
#define late_secret(p) ((int (*)(int, int))(void *)GetProcAddress(LoadLibraryA(p), "secret"))
#else
#include <unistd.h>
#include <sys/mman.h>
#include <dlfcn.h>
#define late_secret(p) ((int (*)(int, int))dlsym(dlopen(p, RTLD_NOW | RTLD_LOCAL), "secret"))
#define API __attribute__((visibility("default"), noinline))
#define DATA __attribute__((visibility("default")))
#define nap(ms) usleep((ms) * 1000)
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

DATA volatile int score, other;
API int add_score(int n) { score += n; other++; return score; }
API int sub_score(int n) { score -= n; other--; return score; }
typedef int (*op)(int);
DATA op volatile table[2] = {add_score, sub_score};
API int dispatch(int i, int n) { int r = table[i & 1](n); other ^= r; return r + 1; }          /* the file alone cannot say where this call goes */
API int greet(const char *name) { return (int)strlen(name) + other * 0; }
API int hot(int x) { other += x; return x * 3 + other * 0; }
API int secret(int a, int b) { other += a; return a * 100 + b + other * 0; }                    /* only runs on the command "secret" */
API int patched(int x) { other += x; return x + 1 + other * 0; }                               /* "patch" changes one byte of it */
API int never(int x) { other -= x; return x - 1; }

static void patch(void) {
    unsigned char *p = (unsigned char *)patched + 20;
#ifdef _WIN32
    DWORD o; VirtualProtect(p, 1, PAGE_EXECUTE_READWRITE, &o);
#else
    mprotect((void *)((size_t)p & ~4095ul), 8192, PROT_READ | PROT_WRITE | PROT_EXEC);
#endif
    *p ^= 1;
}

#ifdef _WIN32
API DWORD WINAPI worker(void *p) { for (int i = 0; i < 40; i++) { score += 1000; Sleep(20); } return 0; }
static void spawn(void) { CreateThread(0, 0, worker, 0, 0, 0); }
#else
#include <pthread.h>
API void *worker(void *p) { for (int i = 0; i < 40; i++) { score += 1000; usleep(20000); } return 0; }
static void spawn(void) { pthread_t t; pthread_create(&t, 0, worker, 0); }
#endif

int main(int c, char **v) {
    char cmd[64], old[64] = "";
    int (*late)(int, int) = 0;                                   /* "load" loads the library named in argv[2], a copy of this same code */
    if (c < 2) { printf("%d\n", dispatch(0, 5) + dispatch(1, 2) + greet("short run") + never(0)); return 0; }
    for (int i = 0; i < 1200; i++) {
        FILE *f = fopen(v[1], "r");
        size_t n = f ? fread(cmd, 1, 63, f) : 0;
        if (f) fclose(f);
        cmd[n] = 0;
        dispatch(i, i % 3 ? 10 : 4);
        greet("compadre");
        for (int k = 0; k < 1000; k++) hot(k);
        if (strcmp(cmd, old)) {
            strcpy(old, cmd);
            if (!strncmp(cmd, "secret", 6)) secret(7, 5);
            if (!strncmp(cmd, "patch", 5)) patch();
            if (!strncmp(cmd, "thread", 6)) spawn();
            if (!strncmp(cmd, "load", 4) && c > 2) late = late_secret(v[2]);
            if (!strncmp(cmd, "million", 7)) for (int k = 0; k < 1000000; k++) hot(k);
            if (!strncmp(cmd, "stop", 4)) return 7;
        }
        if (late) late(7, 5);
        printf("tick %d\n", i); fflush(stdout);
        nap(50);
    }
    return 3;
}
