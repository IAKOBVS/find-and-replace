#include "unit_harness.h"
#include <stdlib.h>

static int fail_realloc;

static void *
unit_realloc(void *ptr, size_t size)
{
	if (fail_realloc)
		return NULL;
	return realloc(ptr, size);
}

#define realloc unit_realloc
#include "../../../../src/ui.c"
#undef realloc

static jstr_twoway_ty unit_twoway;

static void
unit_twoway_init(const char *find)
{
	memset(&unit_twoway, 0, sizeof unit_twoway);
	(void)jstr_memmem_comp(&unit_twoway, find, strlen(find));
}

static void
unit_files_free(files_ty *files)
{
	for (size_t i = 0; i < files->size; ++i) {
		free(files->data[i].fname);
		jstr_free_j(&files->data[i].content);
	}
	free(files->data);
	memset(files, 0, sizeof *files);
}

static void
unit_stdout_to_devnull(int *saved, int *devnull)
{
	*saved = dup(STDOUT_FILENO);
	*devnull = open("/dev/null", O_WRONLY);
	CHECK(*saved >= 0 && *devnull >= 0);
	(void)dup2(*devnull, STDOUT_FILENO);
	close(*devnull);
}

static void
unit_stdout_restore(int saved)
{
	(void)dup2(saved, STDOUT_FILENO);
	close(saved);
}

int
main(void)
{
	/* Unbuffered streams make write failures visible immediately. */
	(void)setvbuf(stdout, NULL, _IONBF, 0);
	(void)setvbuf(stderr, NULL, _IONBF, 0);

	/* ui_report_changed: stderr and stdout write failures. */
	const int saved_err = dup(STDERR_FILENO);
	CHECK(saved_err >= 0);
	close(STDERR_FILENO);
	G.mode = 0;
	CHECK(ui_report_changed("f", 1) == JSTR_RET_ERR);
	CHECK(ui_report_changed("f", 0) == JSTR_RET_ERR);
	const int saved_out = dup(STDOUT_FILENO);
	CHECK(saved_out >= 0);
	close(STDOUT_FILENO);
	G.mode = MODE_PRINT_CHANGES;
	CHECK(ui_report_changed("f", 1) == JSTR_RET_ERR);
	CHECK(ui_report_changed("f", 0) == JSTR_RET_ERR);
	(void)dup2(saved_out, STDOUT_FILENO);
	close(saved_out);
	(void)dup2(saved_err, STDERR_FILENO);
	close(saved_err);
	G.mode = 0;

	/* matches_reserve reports allocation failure. */
	matches_ty matches;
	memset(&matches, 0, sizeof matches);
	fail_realloc = 1;
	CHECK(matches_reserve(&matches, 100) == JSTR_RET_ERR);
	fail_realloc = 0;
	free(matches.data);
	ranges_ty ranges;
	memset(&ranges, 0, sizeof ranges);
	fail_realloc = 1;
	CHECK(ranges_reserve(&ranges, 100) == JSTR_RET_ERR);
	fail_realloc = 0;
	free(ranges.data);

	/* Helpers bail out once stdout is in an error state. */
	const int err_out = dup(STDOUT_FILENO);
	CHECK(err_out >= 0);
	close(STDOUT_FILENO);
	(void)fputc('x', stdout);
	CHECK(ui_ok() == 0);
	ui_print_size_t(123);
	print_line_prefix("f", 1, 1, 0, "", 0, "", 0);
	unsigned short col = 0;
	ui_print_diff_line_chars("x", 1, 10, &col);
	(void)dup2(err_out, STDOUT_FILENO);
	close(err_out);
	clearerr(stdout);
	CHECK(ui_ok() == 1);

	/* Tab expansion in diff lines. */
	int saved;
	int devnull;
	unit_stdout_to_devnull(&saved, &devnull);
	col = 5;
	ui_print_diff_line_chars("a\tb", 3, 20, &col);
	unit_stdout_restore(saved);

	/* ui_file_pushback: cache budget exhausted leaves the buffer with caller. */
	files_ty files;
	memset(&files, 0, sizeof files);
	files.total_content_size = SIZE_MAX;
	jstr_ty cached = JSTR_INIT;
	(void)jstr_append_len_j(&cached, "x", 1);
	struct stat st;
	memset(&st, 0, sizeof st);
	st.st_size = 1;
	st.st_mode = 0600;
	ui_file_pushback(&files, "f", 1, &st, &cached);
	CHECK(files.size == 1);
	CHECK(files.data[0].content.data == NULL);
	CHECK(cached.data != NULL);
	jstr_free_j(&cached);
	unit_files_free(&files);

	/* preview cache rendering: overflow clamp, empty range, body copy. */
	G.preview_cache_valid = 1;
	preview_cache.size = 1;
	preview_cache.cap = 1;
	preview_cache.lines = calloc(1, sizeof *preview_cache.lines);
	CHECK(preview_cache.lines != NULL);
	preview_cache.lines[0].fname = "f";
	preview_cache.lines[0].fname_len = 1;
	preview_cache.lines[0].line = 1;
	preview_cache.lines[0].prefix_len = 0;
	preview_cache.lines[0].fname_color = "";
	preview_cache.lines[0].line_color = "";
	preview_cache.lines[0].bytes = (jstr_ty)JSTR_INIT;
	(void)jstr_append_len_j(&preview_cache.lines[0].bytes, "hello", 5);
	unit_stdout_to_devnull(&saved, &devnull);
	ui_preview_cache_render(SIZE_MAX, 0, 2);
	ui_preview_cache_render(0, 0, 8);
	unit_stdout_restore(saved);
	jstr_free_j(&preview_cache.lines[0].bytes);
	free(preview_cache.lines);
	preview_cache.lines = NULL;
	preview_cache.size = 0;
	G.preview_cache_valid = 0;

	/* ui_result: grep collect caches the file content. */
	G.mode = MODE_GREP;
	G.grep_collect = 1;
	args_ty a;
	memset(&a, 0, sizeof a);
	far_result_ty res;
	memset(&res, 0, sizeof res);
	res.path = "f";
	res.path_len = 1;
	res.pr.out = malloc(sizeof *res.pr.out);
	CHECK(res.pr.out != NULL);
	*res.pr.out = (jstr_ty)JSTR_INIT;
	(void)jstr_append_len_j(res.pr.out, "hit\n", 4);
	res.pr.st.st_size = 4;
	res.pr.st.st_mode = 0600;
	CHECK(ui_result(&res, &a) == JSTR_RET_SUCC);
	CHECK(G.files.size == 1);
	free(res.pr.out);
	unit_files_free(&G.files);
	G.grep_collect = 0;

	/* ui_result: confirm scan on a non-tty scans matches and caches hits. */
	G.mode = 0;
	unit_twoway_init("a");
	a.confirm_phase = CONFIRM_SCAN;
	a.t = &unit_twoway;
	a.find = "a";
	a.find_len = 1;
	a.rplc = "X";
	a.rplc_len = 1;
	memset(&res, 0, sizeof res);
	res.path = "f";
	res.path_len = 1;
	res.pr.out = malloc(sizeof *res.pr.out);
	CHECK(res.pr.out != NULL);
	*res.pr.out = (jstr_ty)JSTR_INIT;
	(void)jstr_append_len_j(res.pr.out, "ab\n", 3);
	res.pr.st.st_size = 3;
	res.pr.st.st_mode = 0600;
	const int saved_in = dup(STDIN_FILENO);
	const int saved_out2 = dup(STDOUT_FILENO);
	const int nullfd = open("/dev/null", O_RDWR);
	CHECK(saved_in >= 0 && saved_out2 >= 0 && nullfd >= 0);
	(void)dup2(nullfd, STDIN_FILENO);
	(void)dup2(nullfd, STDOUT_FILENO);
	close(nullfd);
	CHECK(ui_result(&res, &a) == JSTR_RET_SUCC);
	CHECK(G.files.size == 1);
	(void)dup2(saved_in, STDIN_FILENO);
	(void)dup2(saved_out2, STDOUT_FILENO);
	close(saved_in);
	close(saved_out2);
	free(res.pr.out);
	unit_files_free(&G.files);

	/* ui_result: confirm scan without output and the plain success exit. */
	memset(&res, 0, sizeof res);
	CHECK(ui_result(&res, &a) == JSTR_RET_SUCC);
	G.output_mode = OUT_INPLACE;
	a.confirm_phase = CONFIRM_NONE;
	CHECK(ui_result(&res, &a) == JSTR_RET_SUCC);

	SPEC_SYMBOL(ui_report_changed);
	SPEC_SYMBOL(ui_result);
	UNIT_DONE();
}
