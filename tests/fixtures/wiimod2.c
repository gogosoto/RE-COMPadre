/* A second module: it calls into the first one. */
#define API __attribute__((noinline))
extern int mod_twice(int);
extern int m_state;
API int other_user(int x) { return mod_twice(x) + m_state; }
void _prolog(void) { other_user(2); }
void _epilog(void) { }
void _unresolved(void) { }
