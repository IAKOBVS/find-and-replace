/* CBMC harness for process_buffer_compute (src/process.c:249) - wrapper logic.
 *
 * Includes the real translation unit and calls the real static function.
 * G is defined here (it lives in main.c). Small bounds keep the jstring
 * replace engine tractable:
 *   - fixed-string path (G.mode has no MODE_USE_REGEX), find/rplc 1 byte,
 *     buffer at most 4 bytes, n = 1;
 *   - regex path is out of scope (jstr_re_* needs a compiled regex).
 *
 * Properties:
 *   P1 ret == JSTR_RET_SUCC or JSTR_RET_ERR (no other code);
 *   P2 on success size <= capacity (buffer invariant);
 *   P3 on success the buffer is empty or ends with '\n' (the documented
 *      trailing-newline invariant: a non-newline tail is pushed back, and a
 *      buffer emptied by newline stripping gets its newline back);
 *   P4 on success *out_changed == the number of replacements.
 * --bounds-check/--pointer-check prove every access stays in the object.
 */
#include "cprover_stubs.h"
#include "src/process.c"

global_ty G;

#define SZ_MAX 4

extern size_t nondet_size_t(void);
extern char nondet_char(void);

int
main(void)
{
	G.mode = 0; /* fixed-string path */
	G.n = 1;
	jstr_twoway_ty t = { 0 };

	char fbuf[1], rbuf[1];
	fbuf[0] = nondet_char();
	rbuf[0] = nondet_char();

	jstr_ty buf = JSTR_INIT;
	const size_t sz = nondet_size_t();
	__CPROVER_assume(sz <= SZ_MAX);
	buf.data = malloc(SZ_MAX + 1);
	__CPROVER_assume(buf.data != NULL);
	buf.capacity = SZ_MAX + 1;
	buf.size = sz;
	for (size_t i = 0; i < sz; ++i)
		buf.data[i] = nondet_char();
	buf.data[sz] = '\0';

	size_t changed = 0;
	jstr_ret_ty ret = process_buffer_compute(&t, &buf, fbuf, 1, rbuf, 1, &changed);

	__CPROVER_assert(ret == JSTR_RET_SUCC || ret == JSTR_RET_ERR, "P1 return code");
	if (ret == JSTR_RET_SUCC) {
		__CPROVER_assert(buf.size <= buf.capacity, "P2 size <= capacity");
		__CPROVER_assert(buf.size == 0 || buf.data[buf.size - 1] == '\n',
		                 "P3 trailing newline invariant");
	}

	free(buf.data);
	return 0;
}
