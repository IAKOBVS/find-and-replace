#include "unit_harness.h"
#include "../../../../src/procfs.c"

#include "../../include/io.h"
#include "../../include/pipeline.h"
#include "../../include/process.h"
#include "../../include/procfs.h"
#include "../../include/spsc.h"
#include "../../include/ui.h"
#include "../../include/vim.h"

static void
unit_jset(jstr_ty *j, const char *s)
{
	jstr_empty_j(j);
	(void)jstr_append_len_j(j, s, strlen(s));
}

static void
unit_jfree(jstr_ty *j)
{
	jstr_free_j(j);
}

static root_ctx_ty unit_root;
static args_ty unit_args;
static jstr_twoway_ty unit_twoway;

static void
unit_root_init(void)
{
	memset(&unit_root, 0, sizeof unit_root);
	memset(&unit_args, 0, sizeof unit_args);
	unit_root.a = &unit_args;
	unit_root.t = &unit_twoway;
	atomic_init(&unit_root.cancel, false);
	atomic_init(&unit_root.total, 0);
	atomic_init(&unit_root.jobs_done, 0);
	atomic_init(&unit_root.workers_done, 0);
	atomic_init(&unit_root.eos_taken, false);
	atomic_init(&unit_root.eos_sent, false);
	atomic_init(&unit_root.phase, ROOT_STARTING);
	atomic_init(&unit_root.ftw_ret, 0);
	atomic_init(&unit_root.prod_errs, 0);
}

static void
unit_twoway_init(const char *find)
{
	memset(&unit_twoway, 0, sizeof unit_twoway);
	(void)jstr_memmem_comp(&unit_twoway, find, strlen(find));
}

static void
unit_pipeline_reset(void)
{
	pipeline_set_workers(1);
	pipeline_start();
	pipeline_shutdown();
}


int
main(void)
{
	struct procfs_iter it;
	const char *key = NULL, *val = NULL;
	unsigned int key_len = 0, val_len = 0;
	procfs_iter_init(&it, "MemAvailable: 10 kB\n", 20);
	CHECK(procfs_iter_next(&it, &key, &key_len, &val, &val_len, ':') == 1);
	CHECK(key_len == 12 && memcmp(key, "MemAvailable", 12) == 0);
	CHECK(val_len > 0 && memcmp(val, "10 kB", 5) == 0);
	CHECK(procfs_iter_next(&it, &key, &key_len, &val, &val_len, ':') == 0);
	procfs_iter_init(&it, "no delimiter\n   Key   :   value   ", 33);
	CHECK(procfs_iter_next(&it, &key, &key_len, &val, &val_len, ':') == 1);
	CHECK(key_len == 3 && memcmp(key, "Key", 3) == 0);
	CHECK(val_len == 5 && memcmp(val, "value", 5) == 0);
	CHECK(procfs_iter_next(&it, &key, &key_len, &val, &val_len, ':') == 0);
	SPEC_SYMBOL(procfs_iter_next);
	UNIT_DONE();
}
