#include "unit_harness.h"
#include "../../../../src/terminal.c"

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
	int p[2];
	CHECK(pipe(p) == 0);
	int old_stdin = dup(STDIN_FILENO);
	CHECK(old_stdin >= 0);
	CHECK(dup2(p[0], STDIN_FILENO) >= 0);
	CHECK(confirm_read_key_timeout(NULL, 0) == KEY_NONE);
	CHECK(dup2(old_stdin, STDIN_FILENO) >= 0);
	close(old_stdin); close(p[0]); close(p[1]);
	char path[PATH_MAX]; UNIT_TMP(path, "keys-timeout");
	unit_write_file(path, "x", 1);
	int fd = open(path, O_RDONLY);
	int old_fd = dup(STDIN_FILENO);
	CHECK(fd >= 0 && old_fd >= 0);
	CHECK(dup2(fd, STDIN_FILENO) >= 0);
	close(fd);
	char c = 0;
	CHECK(confirm_read_key_timeout(&c, 100) == KEY_CHAR && c == 'x');
	CHECK(dup2(old_fd, STDIN_FILENO) >= 0);
	close(old_fd); unlink(path);
	SPEC_SYMBOL(confirm_read_key_timeout);
	UNIT_DONE();
}
