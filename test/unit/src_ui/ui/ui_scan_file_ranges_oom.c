#include "unit_harness.h"

static int unit_realloc_fail;
static size_t unit_realloc_fail_size;
static void *unit_realloc(void *p, size_t sz);

#define realloc unit_realloc
#include "../../../../src/ui.c"
#undef realloc

#include "../../include/io.h"
#include "../../include/pipeline.h"
#include "../../include/process.h"
#include "../../include/procfs.h"
#include "../../include/spsc.h"
#include "../../include/ui.h"
#include "../../include/vim.h"

static void *
unit_realloc(void *p, size_t sz)
{
	if (unit_realloc_fail && sz == unit_realloc_fail_size) {
		unit_realloc_fail = 0;
		return NULL;
	}
	return realloc(p, sz);
}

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
	G.cflags = JSTR_RE_CF_EXTENDED;
	CHECK(jstr_re_comp(&G.regex, "(a)", G.cflags) == JSTR_RE_RET_NOERROR);

	jstr_ty buf = JSTR_INIT;
	(void)jstr_append_len_j(&buf, "aa\n", 3);
	unit_twoway_init("(a)");
	size_t out = 0;

	/* Pre-grow the match list so the only realloc in the block loop is the
	 * first ranges_reserve call, then make exactly that allocation fail.
	 * The old code only FAR_ASSERTed the return value (compiled away in
	 * release) and dereferenced the NULL range array; it must instead
	 * propagate JSTR_RET_ERR. */
	CHECK(matches_reserve(&G.matches, 8) == JSTR_RET_SUCC);
	unit_realloc_fail_size = 2 * sizeof(range_ty);
	unit_realloc_fail = 1;
	CHECK(ui_scan_file(&unit_twoway, &buf, "f", 1, "(a)", 3, "X", 1, &out) == JSTR_RET_ERR);
	CHECK(unit_realloc_fail == 0);

	jstr_re_free(&G.regex);
	jstr_free_j(&buf);
	free(G.matches.data);
	memset(&G.matches, 0, sizeof G.matches);
	free(G.old_ranges.data);
	memset(&G.old_ranges, 0, sizeof G.old_ranges);
	free(G.new_ranges.data);
	memset(&G.new_ranges, 0, sizeof G.new_ranges);
	jstr_free_j(&G.new_buf);
	(void)dup2(saved, STDOUT_FILENO);
	close(saved);
	G.mode = 0;
	G.n = 1;
	SPEC_SYMBOL(ui_scan_file);
	UNIT_DONE();
}
