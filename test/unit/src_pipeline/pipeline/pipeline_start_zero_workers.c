#include "unit_harness.h"

static int unit_ncpu;

static long
unit_sysconf(int name)
{
	(void)name;
	return unit_ncpu;
}

#define sysconf unit_sysconf
#include "../../../../src/pipeline.c"
#undef sysconf

int
main(void)
{
	unsetenv("FAR_THREADS");
	unit_ncpu = 0;
	CHECK(default_workers() == 1);

	memset(&P, 0, sizeof P);
	CHECK(pipeline_start() == 0);
	CHECK(P.worker_count == 1);
	pipeline_shutdown();

	/* Worker count overflow is rejected before any state is allocated. */
	P.requested_workers = SIZE_MAX / sizeof(b_worker_ty) + 1;
	CHECK(pipeline_start() == -1);
	atomic_store_explicit(&pipe_life, PIPE_STOPPED, memory_order_release);
	root_ctx_ty root;
	memset(&root, 0, sizeof root);
	CHECK(pipeline_run(&root) == JSTR_RET_ERR);
	P.requested_workers = 0;
	atomic_store_explicit(&pipe_life, PIPE_STOPPED, memory_order_release);

	SPEC_SYMBOL(pipeline_start);
	SPEC_SYMBOL(pipeline_run);
	UNIT_DONE();
}
