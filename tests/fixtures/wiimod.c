/* A code module for wii.c: it uses the main program's functions and data, as game modules do. */
#define API __attribute__((noinline))
extern int leaf_add(int, int);
extern int g_value;

int m_state;
int m_data = 5;

API int mod_twice(int x) { return leaf_add(x, x) + g_value; }
API int mod_local(int x) { m_state += x; return mod_twice(x) + m_data; }
int (*const m_funcs[2])(int) = {mod_twice, mod_local};
void _prolog(void) { m_data = mod_local(1); }
void _epilog(void) { m_state = 0; }
void _unresolved(void) { }
