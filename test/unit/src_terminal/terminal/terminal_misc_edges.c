#define _GNU_SOURCE
#include "unit_harness.h"
#include <stdlib.h>

static int fail_malloc;
static int fail_calloc;
static int fail_realloc;

static void *
unit_malloc(size_t size)
{
	if (fail_malloc)
		return NULL;
	return malloc(size);
}

static void *
unit_calloc(size_t count, size_t size)
{
	if (fail_calloc)
		return NULL;
	return calloc(count, size);
}

static void *
unit_realloc(void *ptr, size_t size)
{
	if (fail_realloc)
		return NULL;
	return realloc(ptr, size);
}

#define malloc unit_malloc
#define calloc unit_calloc
#define realloc unit_realloc
#include "../../../../src/terminal.c"
#undef malloc
#undef calloc
#undef realloc

static void
unit_pipeline_reset(void)
{
	pipeline_set_workers(1);
	pipeline_start();
	pipeline_shutdown();
}

static void
unit_stdout_to_devnull(int *saved, int *nullfd)
{
	*saved = dup(STDOUT_FILENO);
	*nullfd = open("/dev/null", O_WRONLY);
	CHECK(*saved >= 0 && *nullfd >= 0);
	(void)dup2(*nullfd, STDOUT_FILENO);
	close(*nullfd);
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
	int saved;
	int nullfd;

	/* confirm_read_key_timeout: no input within the timeout. */
	int pipefd[2];
	CHECK(pipe(pipefd) == 0);
	const int saved_in = dup(STDIN_FILENO);
	CHECK(saved_in >= 0);
	(void)dup2(pipefd[0], STDIN_FILENO);
	close(pipefd[0]);
	char key_ch = 0;
	CHECK(confirm_read_key_timeout(&key_ch, 0) == KEY_NONE);
	(void)dup2(saved_in, STDIN_FILENO);
	close(saved_in);
	close(pipefd[1]);

	/* Terminal dimensions come from the tty, trying stdout, stdin, stderr. */
	const int master = posix_openpt(O_RDWR | O_NOCTTY);
	CHECK(master >= 0);
	CHECK(grantpt(master) == 0);
	CHECK(unlockpt(master) == 0);
	const char *slave_name = ptsname(master);
	CHECK(slave_name != NULL);
	const int slave = open(slave_name, O_RDWR | O_NOCTTY);
	CHECK(slave >= 0);
	struct winsize ws;
	memset(&ws, 0, sizeof ws);
	ws.ws_row = 45;
	ws.ws_col = 123;
	CHECK(ioctl(slave, TIOCSWINSZ, &ws) == 0);
	int saved_fds[3];
	for (int i = 0; i < 3; ++i) {
		saved_fds[i] = dup(i);
		CHECK(saved_fds[i] >= 0);
		(void)dup2(slave, i);
	}
	close(slave);
	env_cols = NULL;
	env_lines = NULL;
	CHECK(get_terminal_cols() == 123);
	CHECK(get_terminal_rows() == 45);
	nullfd = open("/dev/null", O_WRONLY);
	CHECK(nullfd >= 0);
	(void)dup2(nullfd, STDOUT_FILENO);
	CHECK(get_terminal_cols() == 123);
	CHECK(get_terminal_rows() == 45);
	(void)dup2(nullfd, STDIN_FILENO);
	CHECK(get_terminal_cols() == 123);
	CHECK(get_terminal_rows() == 45);
	close(nullfd);
	for (int i = 0; i < 3; ++i) {
		(void)dup2(saved_fds[i], i);
		close(saved_fds[i]);
	}
	close(master);

	/* Interactive flag parser ignores unknown characters. */
	parse_interactive_flags("q", 1);

	/* File filter rejects on include mismatch. */
	G.have_include = 1;
	CHECK(jstr_re_comp(&G.include_re, "a.*", 0) == JSTR_RE_RET_NOERROR);
	file_ty file;
	memset(&file, 0, sizeof file);
	file.fname = "b.txt";
	file.fname_len = 5;
	jstr_ty files_buf = JSTR_INIT;
	CHECK(interactive_file_pass(&file, &files_buf) == 0);
	G.have_include = 0;
	jstr_re_free(&G.include_re);

	/* Nothing selected: emit is a no-op. */
	G.grep_lines.size = 0;
	grep_emit_selected();

	/* Retire nodes: failed publish stays pending, later flush succeeds. */
	grep_retire_node_ty pending;
	memset(&pending, 0, sizeof pending);
	grep_retire_pending = &pending;
	CHECK(grep_retire_flush() == 1);
	CHECK(pending.owner == RETIRE_C_PENDING);
	grep_retire_pending = NULL;

	/* Discard: allocation failure frees the lines inline. */
	grep_lines_ty lines;
	memset(&lines, 0, sizeof lines);
	lines.data = calloc(1, sizeof *lines.data);
	CHECK(lines.data != NULL);
	lines.data[0].owner = malloc(4);
	CHECK(lines.data[0].owner != NULL);
	lines.size = 1;
	lines.cap = 1;
	fail_malloc = 1;
	grep_lines_discard(0, &lines);
	fail_malloc = 0;
	CHECK(lines.data == NULL && lines.size == 0);

	/* Discard: failed publish parks the node on the pending list. */
	memset(&lines, 0, sizeof lines);
	lines.data = calloc(1, sizeof *lines.data);
	CHECK(lines.data != NULL);
	lines.data[0].owner = malloc(4);
	CHECK(lines.data[0].owner != NULL);
	lines.size = 1;
	lines.cap = 1;
	grep_lines_discard(0, &lines);
	CHECK(grep_retire_pending != NULL);
	pipeline_set_workers(1);
	CHECK(pipeline_start() == 0);
	CHECK(grep_retire_flush() == 0);
	CHECK(grep_retire_pending == NULL);
	pipeline_shutdown();

	/* Sending a config to workers without a live pipeline frees it again. */
	jstr_ty cfg_buf = JSTR_INIT;
	grep_send_cfg(GREP_CFG_UPDATE, 1, 1, &cfg_buf, &cfg_buf, &cfg_buf, &cfg_buf);

	/* Header rendering marks a full preview with '+'. */
	G.preview_full = 1;
	unit_stdout_to_devnull(&saved, &nullfd);
	render_tui_header_and_stats(1, 2, 3);
	unit_stdout_restore(saved);
	G.preview_full = 0;

	/* Reserve/allocation failures terminate the process. */
	UNIT_EXPECT_EXIT(EXIT_FAILURE, {
		fail_realloc = 1;
		grep_lines_ty l;
		memset(&l, 0, sizeof l);
		grep_lines_reserve(&l, 100);
	});
	fail_realloc = 0;
	UNIT_EXPECT_EXIT(EXIT_FAILURE, {
		jstr_ty b = JSTR_INIT;
		(void)jstr_append_len_j(&b, "abc", 3);
		fail_malloc = 1;
		(void)grep_dup(&b);
	});
	fail_malloc = 0;
	UNIT_EXPECT_EXIT(EXIT_FAILURE, {
		fail_calloc = 1;
		jstr_ty e = JSTR_INIT;
		grep_send_cfg(GREP_CFG_UPDATE, 1, 1, &e, &e, &e, &e);
	});
	fail_calloc = 0;

	/* Render helpers bail out when stdout is in an error state. */
	(void)setvbuf(stdout, NULL, _IONBF, 0);
	const int err_out = dup(STDOUT_FILENO);
	CHECK(err_out >= 0);
	close(STDOUT_FILENO);
	(void)fputc('x', stdout);
	CHECK(ui_ok() == 0);
	grep_line_ty gl;
	memset(&gl, 0, sizeof gl);
	grep_print_line(&gl, 0, 0);
	field_info_ty info;
	memset(&info, 0, sizeof info);
	jstr_ty empty = JSTR_INIT;
	confirm_render_field(&info, &empty, 0);
	(void)dup2(err_out, STDOUT_FILENO);
	close(err_out);
	clearerr(stdout);

	SPEC_SYMBOL(grep_print_line);
	SPEC_SYMBOL(grep_send_cfg);
	SPEC_SYMBOL(grep_retire_flush);
	UNIT_DONE();
}
