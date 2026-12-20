#include "unit_harness.h"
#include "../../../../src/ui.c"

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
	G.preview_lines_printed = 0; G.selected_line = 0;
	range_ty r = {0, 1};

	char path[PATH_MAX]; UNIT_TMP(path, "cap");
	UNIT_CAPTURE_BEGIN(path);
	print_diff_lines("ab", 2, &r, 1, "", 0, "", 0, "", 0, "f", 1, 1, 0);

	range_ty multi[] = { {1, 3}, {2, 5}, {4, 4}, {6, 8}, {9, 12}, {30, 32} };
	const char multiline[] = "abcdef\nghij\nkl\n";
	SECTION("ranges advance, re-enter unmatched, and skip past line end");
	print_diff_lines(multiline, strlen(multiline), multi, 6, "", 0, "", 0, "", 0, "f", 1, 1, 1);

	SECTION("final line without newline");
	range_ty late = {1, 2};
	print_diff_lines("xy", 2, &late, 1, "", 0, "", 0, "", 0, "f", 1, 1, 0);

	SECTION("trailing newline with trailing_nl clear");
	print_diff_lines("one\n", 4, &r, 1, "", 0, "", 0, "", 0, "f", 1, 1, 0);

	SECTION("capturing into a full cache stops rendering mid-buffer");
	preview_capturing = 1;
	preview_cache.full = 1;
	print_diff_lines("one\ntw", 6, &r, 1, "", 0, "", 0, "", 0, "f", 1, 1, 0);
	print_diff_lines("tw", 2, &r, 1, "", 0, "", 0, "", 0, "f", 1, 1, 0);
	print_diff_lines("one\n", 4, &r, 1, "", 0, "", 0, "", 0, "f", 1, 1, 1);
	print_diff_lines("", 0, NULL, 0, "", 0, "", 0, "", 0, "f", 1, 1, 1);
	preview_cache.full = 0;
	preview_capturing = 0;

	UNIT_CAPTURE_END();
	char cap_buf[1024];
	CHECK(unit_read_file(path, cap_buf, sizeof cap_buf) > 0);
	CHECK(strstr(cap_buf, ":1") != NULL);
	unlink(path);
	SPEC_SYMBOL(print_diff_lines);
	UNIT_DONE();
}
