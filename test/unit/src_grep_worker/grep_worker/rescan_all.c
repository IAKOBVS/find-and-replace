#include "unit_harness.h"
#include "../../../../src/grep_worker.c"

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
	memset(&C, 0, sizeof C);
	C.ready = 1; C.gen = 1; C.limit = (size_t)-1;
	cache_size = 0; sent_matches = 0; d_worker = 999;
	rescan_all(0);
	CHECK(sent_matches == 0);

	char path[PATH_MAX];
	char dir[PATH_MAX];
	UNIT_TMP(path, "rescan-file");
	UNIT_TMP(dir, "rescan-dir");
	unit_write_file(path, "hit\n", 4);
	CHECK(mkdir(dir, 0700) == 0);
	cache = calloc(1, sizeof *cache);
	CHECK(cache != NULL);
	cache_cap = 1;
	cache_size = 1;
	cache[0].state = CACHE_DISK_ONLY;
	cache[0].fname = strdup(path);
	cache[0].fname_len = strlen(path);
	rescan_all(0);
	CHECK(cache[0].size == 4);
	free(cache[0].fname);
	cache[0].fname = strdup("/nonexistent-far-rescan");
	cache[0].fname_len = strlen(cache[0].fname);
	rescan_all(0);
	free(cache[0].fname);
	cache[0].fname = strdup(dir);
	cache[0].fname_len = strlen(cache[0].fname);
	rescan_all(0);
	free(cache[0].fname);
	/* A cached entry is rescanned from memory without touching the disk. */
	unit_write_file(path, "hit\n", 4);
	cache[0].state = CACHE_CACHED;
	cache[0].size = 123;
	cache[0].fname = strdup(path);
	cache[0].fname_len = strlen(cache[0].fname);
	unit_jset(&cache[0].content, "hit\n");
	rescan_all(0);
	CHECK(cache[0].size == 123);
	jstr_free_j(&cache[0].content);
	free(cache[0].fname);
	/* A readable stat but failing read is skipped, not fatal. */
	if (geteuid() != 0) {
		CHECK(chmod(path, 0) == 0);
		cache[0].state = CACHE_DISK_ONLY;
		cache[0].fname = strdup(path);
		cache[0].fname_len = strlen(cache[0].fname);
		rescan_all(0);
		free(cache[0].fname);
		CHECK(chmod(path, 0644) == 0);
	}
	free(cache);
	cache = NULL;
	cache_size = 0;
	cache_cap = 0;
	unlink(path);
	rmdir(dir);
	SPEC_SYMBOL(rescan_all);
	UNIT_DONE();
}
