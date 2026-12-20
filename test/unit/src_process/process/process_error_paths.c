#include "unit_harness.h"
#include <stdlib.h>

static int fail_at = -1;
static int alloc_calls;

static void *
unit_malloc(size_t size)
{
	if (fail_at >= 0 && alloc_calls++ == fail_at)
		return NULL;
	return malloc(size);
}

static void *
unit_calloc(size_t count, size_t size)
{
	if (fail_at >= 0 && alloc_calls++ == fail_at)
		return NULL;
	return calloc(count, size);
}

#define malloc unit_malloc
#define calloc unit_calloc
#include "../../../../src/process.c"
#undef malloc
#undef calloc

static void
unit_faults_reset(void)
{
	fail_at = -1;
	alloc_calls = 0;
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

static int
unit_stdin_from(const char *path)
{
	const int fd = open(path, O_RDONLY);
	if (fd < 0)
		return -1;
	const int old_fd = dup(STDIN_FILENO);
	if (old_fd < 0) {
		close(fd);
		return -1;
	}
	(void)dup2(fd, STDIN_FILENO);
	close(fd);
	return old_fd;
}

static void
unit_stdin_restore(int old_fd)
{
	(void)dup2(old_fd, STDIN_FILENO);
	close(old_fd);
}

int
main(void)
{
	char path[PATH_MAX];
	char missing[PATH_MAX];
	char data[16];
	struct stat st;
	process_result_ty res;
	unit_faults_reset();
	G.n = 1;
	UNIT_TMP(path, "proc-err");
	snprintf(missing, sizeof missing, "%s.nope", path);

	/* grep_scan_to_buf: an empty find string is a no-op. */
	jstr_ty out = JSTR_INIT;
	jstr_ty scan = JSTR_INIT;
	(void)jstr_append_len_j(&scan, "xx", 2);
	int matched = 1;
	memset(&unit_twoway, 0, sizeof unit_twoway);
	CHECK(grep_scan_to_buf(&unit_twoway, &scan, "f", 1, "", 0, &out, &matched) == JSTR_RET_SUCC);
	CHECK(matched == 0);
	jstr_free_j(&scan);

	/* process_job: too-short file with no regex/confirm/grep is skipped. */
	unit_write_file(path, "a", 1);
	CHECK(xstat(path, &st) == 0);
	jstr_ty *buf = NULL;
	memset(&res, 0, sizeof res);
	G.mode = 0;
	CHECK(process_job(&unit_twoway, &buf, path, strlen(path), &st, "abc", 3, "X", 1, CONFIRM_NONE, &res) == JSTR_RET_SUCC);
	CHECK(res.err == 0 && res.out == NULL && buf == NULL);

	/* process_job: buffer allocation failure lands in the error exit. */
	unit_write_file(path, "ab\n", 3);
	CHECK(xstat(path, &st) == 0);
	fail_at = 0;
	alloc_calls = 0;
	CHECK(process_job(&unit_twoway, &buf, path, strlen(path), &st, "a", 1, "X", 1, CONFIRM_NONE, &res) == JSTR_RET_SUCC);
	CHECK(res.err == 1 && buf == NULL);
	unit_faults_reset();

	/* process_job: read failure lands in the error exit. */
	CHECK(process_job(&unit_twoway, &buf, missing, strlen(missing), &st, "a", 1, "X", 1, CONFIRM_NONE, &res) == JSTR_RET_SUCC);
	CHECK(res.err == 1);
	if (buf) jstr_free_j(buf);
	buf = NULL;

	/* process_job: binary content is skipped. */
	unit_write_file(path, "a\0b", 3);
	CHECK(xstat(path, &st) == 0);
	CHECK(process_job(&unit_twoway, &buf, path, strlen(path), &st, "a", 1, "X", 1, CONFIRM_NONE, &res) == JSTR_RET_SUCC);
	CHECK(res.err == 0 && res.out == NULL);
	if (buf) { jstr_free_j(buf); buf = NULL; }

	/* process_job: grep collect hands the raw buffer to the caller. */
	unit_write_file(path, "ab\n", 3);
	CHECK(xstat(path, &st) == 0);
	G.mode = MODE_GREP;
	G.grep_collect = 1;
	CHECK(process_job(&unit_twoway, &buf, path, strlen(path), &st, "a", 1, "X", 1, CONFIRM_NONE, &res) == JSTR_RET_SUCC);
	CHECK(res.out != NULL && buf == NULL);
	jstr_free_j(res.out);
	G.grep_collect = 0;

	/* process_job: grep tmp allocation failure. */
	unit_write_file(path, "ab\n", 3);
	CHECK(xstat(path, &st) == 0);
	fail_at = 1;
	alloc_calls = 0;
	CHECK(process_job(&unit_twoway, &buf, path, strlen(path), &st, "a", 1, "X", 1, CONFIRM_NONE, &res) == JSTR_RET_SUCC);
	CHECK(res.err == 1);
	if (buf) { jstr_free_j(buf); buf = NULL; }
	unit_faults_reset();

	/* process_job: grep match is published and the scratch buffer emptied. */
	unit_twoway_init("a");
	CHECK(process_job(&unit_twoway, &buf, path, strlen(path), &st, "a", 1, "X", 1, CONFIRM_NONE, &res) == JSTR_RET_SUCC);
	CHECK(res.matched == 1 && res.out != NULL && res.err == 0);
	jstr_free_j(res.out);
	if (buf) { jstr_free_j(buf); buf = NULL; }
	G.mode = 0;

	/* process_job: confirm scan publishes the loaded buffer. */
	CHECK(process_job(&unit_twoway, &buf, path, strlen(path), &st, "a", 1, "X", 1, CONFIRM_SCAN, &res) == JSTR_RET_SUCC);
	CHECK(res.out != NULL && buf == NULL);
	jstr_free_j(res.out);

	/* process_stdin_job: empty find in grep mode returns immediately. */
	int old_fd = unit_stdin_from(path);
	CHECK(old_fd >= 0);
	G.mode = MODE_GREP;
	memset(&res, 0, sizeof res);
	CHECK(process_stdin_job(&unit_twoway, &buf, "", 0, "X", 1, &res) == JSTR_RET_SUCC);
	CHECK(res.out == NULL);

	/* process_stdin_job: buffer allocation failure. */
	G.mode = 0;
	fail_at = 0;
	alloc_calls = 0;
	CHECK(process_stdin_job(&unit_twoway, &buf, "a", 1, "X", 1, &res) == JSTR_RET_SUCC);
	CHECK(res.err == 1 && buf == NULL);
	unit_faults_reset();

	/* process_stdin_job: grep tmp allocation failure. */
	G.mode = MODE_GREP;
	fail_at = 1;
	alloc_calls = 0;
	CHECK(process_stdin_job(&unit_twoway, &buf, "a", 1, "X", 1, &res) == JSTR_RET_SUCC);
	CHECK(res.err == 1);
	if (buf) { jstr_free_j(buf); buf = NULL; }
	unit_faults_reset();

	/* process_stdin_job: grep match is published. */
	unit_stdin_restore(old_fd);
	old_fd = unit_stdin_from(path);
	CHECK(old_fd >= 0);
	unit_twoway_init("a");
	CHECK(process_stdin_job(&unit_twoway, &buf, "a", 1, "X", 1, &res) == JSTR_RET_SUCC);
	CHECK(res.matched == 1 && res.out != NULL);
	jstr_free_j(res.out);
	if (buf) { jstr_free_j(buf); buf = NULL; }
	unit_stdin_restore(old_fd);
	G.mode = 0;

	/* process_mem_job: buffer allocation failure. */
	file_ty file;
	memset(&file, 0, sizeof file);
	file.fname = missing;
	file.fname_len = strlen(missing);
	file.content_size = 2;
	file.st_mode = 0600;
	fail_at = 0;
	alloc_calls = 0;
	CHECK(process_mem_job(&unit_twoway, &buf, &file, "a", 1, "X", 1, &res) == JSTR_RET_SUCC);
	CHECK(res.err == 1 && buf == NULL);
	unit_faults_reset();

	/* process_mem_job: read failure. */
	CHECK(process_mem_job(&unit_twoway, &buf, &file, "a", 1, "X", 1, &res) == JSTR_RET_SUCC);
	CHECK(res.err == 1);
	if (buf) { jstr_free_j(buf); buf = NULL; }

	/* process_mem_job: backup write failure lands in the error exit. */
	char ro_dir[PATH_MAX];
	char ro_file[PATH_MAX];
	snprintf(ro_dir, sizeof ro_dir, "%s.d", path);
	CHECK(mkdir(ro_dir, 0700) == 0);
	snprintf(ro_file, sizeof ro_file, "%s/data", ro_dir);
	unit_write_file(ro_file, "ab\n", 3);
	CHECK(chmod(ro_dir, 0500) == 0);
	memset(&file, 0, sizeof file);
	file.fname = ro_file;
	file.fname_len = strlen(ro_file);
	file.content_size = 3;
	file.st_mode = 0600;
	G.output_mode = OUT_BACKUP;
	G.bak_suffix = ".bak";
	G.bak_suffix_len = 4;
	CHECK(process_mem_job(&unit_twoway, &buf, &file, "a", 1, "X", 1, &res) == JSTR_RET_SUCC);
	CHECK(res.err == 1);
	if (buf) { jstr_free_j(buf); buf = NULL; }
	(void)chmod(ro_dir, 0700);
	unlink(ro_file);
	rmdir(ro_dir);
	G.output_mode = OUT_STDOUT;
	G.bak_suffix = NULL;
	G.bak_suffix_len = 0;

	(void)unit_read_file(path, data, sizeof data);

	/* result_alloc: dies when the fallback allocation fails. */
	UNIT_EXPECT_EXIT(EXIT_FAILURE, {
		fail_at = 0;
		alloc_calls = 0;
		(void)result_alloc(99);
	});
	unit_faults_reset();

	/* maybe_send_eos barrier and error exits. */
	unit_pipeline_reset();
	unit_root_init();
	atomic_store(&unit_root.eos_taken, true);
	maybe_send_eos(&unit_root, 0); /* workers not done */
	CHECK(atomic_load(&unit_root.phase) == ROOT_DRAINING);
	atomic_store(&unit_root.workers_done, pipeline_worker_count());
	atomic_store(&unit_root.total, 1);
	maybe_send_eos(&unit_root, 0); /* jobs not done */
	CHECK(atomic_load(&unit_root.eos_sent) == false);
	atomic_store(&unit_root.total, 0);
	unit_root.grep_live = 1;
	pipeline_root_set(&unit_root);
	maybe_send_eos(&unit_root, 1); /* invalid worker cannot claim EOS */
	CHECK(atomic_load(&unit_root.eos_sent) == false);
	maybe_send_eos(&unit_root, 0); /* EOS published to the grep queue */
	pipeline_root_set(NULL);
	unit_root.grep_live = 0;
	atomic_store(&unit_root.eos_sent, false);
	UNIT_EXPECT_EXIT(EXIT_FAILURE, { maybe_send_eos(&unit_root, 1); });

	unlink(path);
	SPEC_SYMBOL(process_job);
	SPEC_SYMBOL(process_stdin_job);
	SPEC_SYMBOL(process_mem_job);
	SPEC_SYMBOL(maybe_send_eos);
	UNIT_DONE();
}
