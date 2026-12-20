#include "unit_harness.h"
#include "../../../../src/ui.c"

#include "../../include/io.h"
#include "../../include/pipeline.h"
#include "../../include/process.h"
#include "../../include/procfs.h"
#include "../../include/spsc.h"
#include "../../include/ui.h"
#include "../../include/vim.h"

static jstr_twoway_ty unit_twoway;

static void
unit_twoway_init(const char *find)
{
	memset(&unit_twoway, 0, sizeof unit_twoway);
	(void)jstr_memmem_comp(&unit_twoway, find, strlen(find));
}

int
main(void)
{
	const int saved = dup(STDOUT_FILENO);
	const int nullfd = open("/dev/null", O_WRONLY);
	CHECK(saved >= 0 && nullfd >= 0);
	(void)dup2(nullfd, STDOUT_FILENO);
	close(nullfd);

	memset(&G.matches, 0, sizeof G.matches);
	G.mode = MODE_USE_REGEX;
	G.n = (size_t)-1;
	size_t out = 0;

	/* Backreference in the replacement. */
	G.cflags = JSTR_RE_CF_EXTENDED;
	CHECK(jstr_re_comp(&G.regex, "(a)", G.cflags) == JSTR_RE_RET_NOERROR);
	jstr_ty buf = JSTR_INIT;
	(void)jstr_append_len_j(&buf, "aa\nba\ncc\n", 9);
	unit_twoway_init("(a)");
	CHECK(ui_scan_file(&unit_twoway, &buf, "f", 1, "(a)", 3, "[\\1]", 4, &out) == JSTR_RET_SUCC);
	CHECK(out == 3);

	/* Two matches on one line are merged into a single block. */
	G.cflags = 0;
	jstr_re_free(&G.regex);
	CHECK(jstr_re_comp(&G.regex, "a", 0) == JSTR_RE_RET_NOERROR);
	jstr_empty_j(&buf);
	(void)jstr_append_len_j(&buf, "aa\n", 3);
	unit_twoway_init("a");
	CHECK(ui_scan_file(&unit_twoway, &buf, "f", 1, "a", 1, "X", 1, &out) == JSTR_RET_SUCC);
	CHECK(out == 2);

	/* A match consuming the newline, and a later block whose computed line
	 * number would fall below one. */
	jstr_re_free(&G.regex);
	G.cflags = JSTR_RE_CF_EXTENDED;
	CHECK(jstr_re_comp(&G.regex, "a\nb\n|c", G.cflags) == JSTR_RE_RET_NOERROR);
	jstr_empty_j(&buf);
	(void)jstr_append_len_j(&buf, "a\nb\nc\n", 6);
	unit_twoway_init("a");
	CHECK(ui_scan_file(&unit_twoway, &buf, "f", 1, "a\nb\n|c", 6, "", 0, &out) == JSTR_RET_SUCC);
	CHECK(out == 2);

	jstr_re_free(&G.regex);
	jstr_free_j(&buf);
	free(G.matches.data);
	memset(&G.matches, 0, sizeof G.matches);
	free(G.old_ranges.data);
	free(G.new_ranges.data);
	jstr_free_j(&G.new_buf);
	(void)dup2(saved, STDOUT_FILENO);
	close(saved);
	G.mode = 0;
	G.n = 1;
	SPEC_SYMBOL(ui_scan_file);
	UNIT_DONE();
}
