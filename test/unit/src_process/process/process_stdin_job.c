#include "unit_harness.h"
#include "../../../../src/process.c"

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
	char path[PATH_MAX];
	UNIT_TMP(path, "stdin-job");
	unit_write_file(path, "ab", 2);
	int fd = open(path, O_RDONLY);
	CHECK(fd >= 0);
	int old_fd = dup(STDIN_FILENO);
	CHECK(old_fd >= 0);
	CHECK(dup2(fd, STDIN_FILENO) >= 0);
	close(fd);
	jstr_ty *buf = NULL;
	unit_twoway_init("a");
	G.mode = MODE_PRINT_CHANGES | MODE_COMPILED;
	G.output_mode = OUT_STDOUT;
	G.n = 1;
	process_result_ty res;
	memset(&res, 0, sizeof res);
	CHECK(process_stdin_job(&unit_twoway, &buf, "a", 1, "X", 1, &res) == JSTR_RET_SUCC);
	CHECK(res.out != NULL && res.out->size == 3 && memcmp(res.out->data, "Xb\n", 3) == 0);
	if (res.out) unit_jfree(res.out);
	if (buf) unit_jfree(buf);
	CHECK(dup2(old_fd, STDIN_FILENO) >= 0);
	close(old_fd);
	unlink(path);
	SPEC_SYMBOL(process_stdin_job);
	UNIT_DONE();
}
