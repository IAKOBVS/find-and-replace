#include "unit_harness.h"
#include "../../../../include/pipeline.h"

#define pipeline_work_send unit_work_send
#define pipeline_cmd_recv unit_cmd_recv

int unit_work_send(far_job_ty *job);
root_ctx_ty *unit_cmd_recv(void);

#include "../../../../src/traverse.c"

#undef pipeline_work_send
#undef pipeline_cmd_recv

static root_ctx_ty unit_root_files;
static root_ctx_ty unit_root_mem;
static far_path_stat_ty unit_file_args[2];
static file_ty unit_mem_storage[2];
static const file_ty *unit_mem_files[2];
static root_ctx_ty *unit_cmd_roots[3];
static size_t unit_cmd_index;

int
unit_work_send(far_job_ty *job)
{
	(void)job;
	return -1;
}

root_ctx_ty *
unit_cmd_recv(void)
{
	return unit_cmd_roots[unit_cmd_index++];
}

static void
unit_root_init(root_ctx_ty *root)
{
	memset(root, 0, sizeof *root);
	atomic_init(&root->cancel, false);
	atomic_init(&root->total, 0);
	atomic_init(&root->jobs_done, 0);
	atomic_init(&root->workers_done, 0);
	atomic_init(&root->eos_taken, false);
	atomic_init(&root->eos_sent, false);
	atomic_init(&root->phase, ROOT_STARTING);
	atomic_init(&root->ftw_ret, 0);
	atomic_init(&root->prod_errs, 0);
}

int
main(void)
{
	unit_root_init(&unit_root_files);
	unit_root_files.kind = FAR_ROOT_FILES;
	unit_root_files.file_args = unit_file_args;
	unit_root_files.file_arg_count = 2;
	unit_file_args[0].path = "a";
	unit_file_args[1].path = "b";

	unit_root_init(&unit_root_mem);
	unit_root_mem.kind = FAR_ROOT_MEM;
	unit_root_mem.mem_files = unit_mem_files;
	unit_root_mem.mem_count = 2;
	memset(unit_mem_storage, 0, sizeof unit_mem_storage);
	unit_mem_storage[0].fname = "m0";
	unit_mem_storage[0].fname_len = 2;
	unit_mem_storage[1].fname = "m1";
	unit_mem_storage[1].fname_len = 2;
	unit_mem_files[0] = &unit_mem_storage[0];
	unit_mem_files[1] = &unit_mem_storage[1];

	unit_cmd_roots[0] = &unit_root_files;
	unit_cmd_roots[1] = &unit_root_mem;
	unit_cmd_roots[2] = NULL;
	unit_cmd_index = 0;

	traverse_thread(NULL);

	/* Work publish fails: traverse_emit bails (70), each FILES/MEM loop
	 * stops (165/183), and the EOS publish is accounted (200). */
	CHECK(unit_root_files.seq == 0);
	CHECK(unit_root_mem.seq == 0);
	CHECK(atomic_load(&unit_root_files.prod_errs) == 1);
	CHECK(atomic_load(&unit_root_mem.prod_errs) == 1);
	CHECK(unit_cmd_index == 3);

	SPEC_SYMBOL(traverse_emit);
	SPEC_SYMBOL(traverse_thread);
	UNIT_DONE();
}
