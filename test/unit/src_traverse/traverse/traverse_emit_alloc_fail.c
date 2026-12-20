#include "unit_harness.h"
#include <stdlib.h>
#include "../../../../include/traverse.h"
#include "../../../../include/process.h"
#include "../../../../include/pipeline.h"

static int fail_at = -1;
static int alloc_calls;

static void *
unit_malloc(size_t size)
{
	if (fail_at >= 0 && alloc_calls++ == fail_at)
		return NULL;
	return malloc(size);
}

#define malloc unit_malloc
#include "../../../../src/traverse.c"
#undef malloc

int
main(void)
{
	root_ctx_ty root;
	memset(&root, 0, sizeof root);
	atomic_init(&root.cancel, false);
	atomic_init(&root.prod_errs, 0);
	struct stat st;
	memset(&st, 0, sizeof st);

	fail_at = 0;
	alloc_calls = 0;
	CHECK(traverse_emit(&root, "x", 1, &st, FAR_JOB_FILE, NULL) == JSTR_RET_SUCC);
	CHECK(atomic_load(&root.prod_errs) == 1);

	fail_at = 1;
	alloc_calls = 0;
	CHECK(traverse_emit(&root, "x", 1, &st, FAR_JOB_FILE, NULL) == JSTR_RET_SUCC);
	CHECK(atomic_load(&root.prod_errs) == 2);

	fail_at = -1;
	SPEC_SYMBOL(traverse_emit);
	UNIT_DONE();
}
