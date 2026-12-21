#include "unit_harness.h"
#include "../../../../include/pipeline.h"

#define pipeline_worker_count unit_worker_count
#define pipeline_result_return_try_recv unit_result_return_try_recv
#define pipeline_worker_eos_mark unit_worker_eos_mark
#define pipeline_grep_work_send unit_grep_work_send

size_t unit_worker_count(void);
far_result_ty *unit_result_return_try_recv(size_t worker);
int unit_worker_eos_mark(size_t worker, unsigned long epoch);
int unit_grep_work_send(size_t worker, far_result_ty *res);

#include "../../../../src/process.c"

#undef pipeline_worker_count
#undef pipeline_result_return_try_recv
#undef pipeline_worker_eos_mark
#undef pipeline_grep_work_send

static root_ctx_ty unit_root;

size_t
unit_worker_count(void)
{
	return 1;
}

far_result_ty *
unit_result_return_try_recv(size_t worker)
{
	(void)worker;
	return NULL;
}

int
unit_worker_eos_mark(size_t worker, unsigned long epoch)
{
	(void)worker;
	(void)epoch;
	return 1;
}

int
unit_grep_work_send(size_t worker, far_result_ty *res)
{
	(void)worker;
	(void)res;
	return -1;
}

int
main(void)
{
	memset(&unit_root, 0, sizeof unit_root);
	atomic_init(&unit_root.cancel, false);
	atomic_init(&unit_root.total, 0);
	atomic_init(&unit_root.jobs_done, 0);
	atomic_init(&unit_root.workers_done, 1);
	atomic_init(&unit_root.eos_taken, true);
	atomic_init(&unit_root.eos_sent, false);
	atomic_init(&unit_root.phase, ROOT_DRAINING);
	atomic_init(&unit_root.ftw_ret, 0);
	atomic_init(&unit_root.prod_errs, 0);
	unit_root.grep_live = 1;

	/* EOS cannot be published to the grep queue: line 629. */
	UNIT_EXPECT_EXIT(EXIT_FAILURE, { maybe_send_eos(&unit_root, 0); });

	SPEC_SYMBOL(maybe_send_eos);
	UNIT_DONE();
}
