#define _GNU_SOURCE
#include <stdatomic.h>
#include <stddef.h>
#include <unistd.h>

extern void *__libc_malloc(size_t);
extern void *__libc_calloc(size_t, size_t);
extern void *__libc_realloc(void *, size_t);
extern void __libc_free(void *);

static atomic_ulong malloc_calls;
static atomic_ulong calloc_calls;
static atomic_ulong realloc_calls;
static atomic_ulong free_calls;

void *malloc(size_t n) { atomic_fetch_add_explicit(&malloc_calls, 1, memory_order_relaxed); return __libc_malloc(n); }
void *calloc(size_t n, size_t s) { atomic_fetch_add_explicit(&calloc_calls, 1, memory_order_relaxed); return __libc_calloc(n, s); }
void *realloc(void *p, size_t n) { atomic_fetch_add_explicit(&realloc_calls, 1, memory_order_relaxed); return __libc_realloc(p, n); }
void free(void *p) { atomic_fetch_add_explicit(&free_calls, 1, memory_order_relaxed); __libc_free(p); }

static void emit_num(unsigned long v)
{
    char buf[32];
    int i = (int)sizeof buf;
    if (v == 0) buf[--i] = '0';
    while (v > 0) { buf[--i] = (char)('0' + v % 10); v /= 10; }
    write(2, buf + i, sizeof buf - (size_t)i);
}

__attribute__((destructor)) static void emit_counts(void)
{
    write(2, "ALLOC malloc=", 13); emit_num(atomic_load(&malloc_calls));
    write(2, " calloc=", 8); emit_num(atomic_load(&calloc_calls));
    write(2, " realloc=", 9); emit_num(atomic_load(&realloc_calls));
    write(2, " free=", 6); emit_num(atomic_load(&free_calls));
    write(2, "\\n", 1);
}
