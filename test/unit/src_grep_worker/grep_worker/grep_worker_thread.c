#include "unit_harness.h"
#include "../../include/pipeline.h"

static void *unit_watch;
static int unit_watch_freed;

static void
unit_free(void *p)
{
	if (p == unit_watch)
		unit_watch_freed = 1;
	free(p);
}

#define free unit_free
#include "../../../../src/grep_worker.c"
#undef free

#include "../../include/io.h"
#include "../../include/process.h"
#include "../../include/procfs.h"
#include "../../include/spsc.h"
#include "../../include/ui.h"
#include "../../include/vim.h"

int
main(void)
{
	char path[PATH_MAX];
	UNIT_TMP(path, "grep-thread-log");
	setenv("FAR_GREP_WORKER_LOG", path, 1);
	unlink(path);
	pipeline_set_workers(1);
	CHECK(pipeline_start() == 0);
	grep_cfg_ty *stop = calloc(1, sizeof *stop);
	CHECK(stop != NULL);
	stop->kind = GREP_CFG_STOP;
	unit_watch = stop;
	CHECK(pipeline_grep_cfg_send(0, stop) == 0);
	pipeline_shutdown();
	CHECK(unit_watch_freed);
	char buf[16];
	CHECK(unit_read_file(path, buf, sizeof buf) == 1);
	unsetenv("FAR_GREP_WORKER_LOG");
	unlink(path);
	SPEC_SYMBOL(grep_worker_thread);
	UNIT_DONE();
}
