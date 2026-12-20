#include "unit_harness.h"
#include "../../../../src/ui.c"

#include "../../include/io.h"
#include "../../include/pipeline.h"
#include "../../include/process.h"
#include "../../include/procfs.h"
#include "../../include/spsc.h"
#include "../../include/ui.h"
#include "../../include/vim.h"

int
main(void)
{
	jstr_ty buf = JSTR_INIT;
	jstr_twoway_ty tw;
	memset(&tw, 0, sizeof tw);
	memset(&G.matches, 0, sizeof G.matches);
	G.n = (size_t)-1;
	G.preview_full = 0;

	/* Empty find and empty scan buffers are no-ops. */
	confirm_scan_regex_matches(&buf, 0, 100);
	CHECK(jstr_re_comp(&G.regex, "a", 0) == JSTR_RE_RET_NOERROR);
	(void)jstr_append_len_j(&buf, "\n", 1);
	confirm_scan_regex_matches(&buf, 1, 100);
	jstr_empty_j(&buf);

	/* Match budget exhaustion marks the preview as truncated. */
	(void)jstr_append_len_j(&buf, "aaa", 3);
	G.matches.size = 0;
	confirm_scan_regex_matches(&buf, 1, 0);
	CHECK(G.preview_full == 1);
	CHECK(G.matches.size == 0);
	G.preview_full = 0;

	/* Zero-length matches advance by one byte. */
	jstr_re_free(&G.regex);
	CHECK(jstr_re_comp(&G.regex, "^", 0) == JSTR_RE_RET_NOERROR);
	G.matches.size = 0;
	confirm_scan_regex_matches(&buf, 1, (size_t)-1);
	CHECK(G.matches.size >= 1);

	/* A zero-length match at the end of the scan terminates the loop. */
	jstr_re_free(&G.regex);
	CHECK(jstr_re_comp(&G.regex, "$", 0) == JSTR_RE_RET_NOERROR);
	G.matches.size = 0;
	confirm_scan_regex_matches(&buf, 1, (size_t)-1);
	CHECK(G.matches.size >= 1);

	/* Fixed-string scan: empty find, budget, and single-replacement limit. */
	(void)jstr_memmem_comp(&tw, "a", 1);
	confirm_scan_fixed_matches(&tw, &buf, "", 0, 100);
	G.matches.size = 0;
	confirm_scan_fixed_matches(&tw, &buf, "a", 1, 0);
	CHECK(G.preview_full == 1);
	G.preview_full = 0;
	G.n = 1;
	G.matches.size = 0;
	confirm_scan_fixed_matches(&tw, &buf, "a", 1, 100);
	CHECK(G.matches.size == 1);
	G.n = (size_t)-1;

	/* Non-monotonic line lookup restarts the counter. */
	line_counter_ty lc;
	line_counter_init(&lc, "a\nb\n");
	CHECK(line_counter_get(&lc, 3) == 2);
	CHECK(line_counter_get(&lc, 0) == 1);

	jstr_re_free(&G.regex);
	free(G.matches.data);
	memset(&G.matches, 0, sizeof G.matches);
	jstr_free_j(&buf);
	G.n = 1;
	SPEC_SYMBOL(confirm_scan_regex_matches);
	SPEC_SYMBOL(confirm_scan_fixed_matches);
	SPEC_SYMBOL(line_counter_get);
	UNIT_DONE();
}
