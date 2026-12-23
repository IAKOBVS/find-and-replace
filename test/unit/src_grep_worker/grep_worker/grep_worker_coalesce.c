#include "unit_harness.h"
#include "../../include/pipeline.h"

#include <time.h>

#include "../../../../src/grep_worker.c"

#include "../../include/io.h"
#include "../../include/process.h"
#include "../../include/procfs.h"
#include "../../include/spsc.h"
#include "../../include/ui.h"
#include "../../include/vim.h"

static void
unit_sleep_ms(long ms)
{
	struct timespec ts;
	ts.tv_sec = 0;
	ts.tv_nsec = ms * 1000000L;
	nanosleep(&ts, NULL);
}

static size_t
unit_drain_done(void)
{
	size_t done = 0;
	far_grep_msg_ty *msg;
	while ((msg = pipeline_grep_msg_try_recv(0)) != NULL) {
		if (msg->kind == FAR_GREP_DONE)
			++done;
		grep_msg_release(msg);
	}
	return done;
}

int
main(void)
{
	pipeline_set_workers(1);
	CHECK(pipeline_start() == 0);
	for (int i = 0; i < 3; ++i) {
		grep_cfg_ty *cfg = calloc(1, sizeof *cfg);
		CHECK(cfg != NULL);
		cfg->kind = GREP_CFG_UPDATE;
		cfg->find = strdup("a");
		cfg->find_len = 1;
		cfg->limit = (size_t)-1;
		CHECK(pipeline_grep_cfg_send(0, cfg) == 0);
	}
	/* Queued config updates must coalesce: only the newest configuration
	   matters, so three stacked updates produce one rescan (one DONE). */
	size_t done = 0;
	for (int i = 0; i < 2000 && done == 0; ++i) {
		done += unit_drain_done();
		if (done == 0)
			unit_sleep_ms(1);
	}
	int quiet = 0;
	while (quiet < 100) {
		const size_t got = unit_drain_done();
		if (got != 0) {
			done += got;
			quiet = 0;
		} else {
			++quiet;
			unit_sleep_ms(1);
		}
	}
	CHECK(done == 1);
	/* Fixed-string scan equivalence: one leftmost match per matching line,
	   line number and offsets relative to the line start. */
	jstr_ty content = JSTR_INIT;
	(void)jstr_append_len_j(&content, "aa\nbaa\n\nxaa\nyy\naa", 17);
	C.find = strdup("aa");
	C.find_len = 2;
	C.use_regex = 0;
	C.limit = (size_t)-1;
	C.ready = 1;
	jstr_memmem_comp(&C.twoway, C.find, C.find_len);
	sent_matches = 0;
	scan_content("f", 1, &content);
	batch_flush();
	const struct {
		size_t line;
		size_t off;
		const char *text;
	} expect[] = {
		{ 1, 0, "aa" }, { 2, 1, "baa" }, { 4, 1, "xaa" }, { 6, 0, "aa" },
	};
	size_t seen = 0;
	far_grep_msg_ty *msg;
	while ((msg = pipeline_grep_msg_try_recv(0)) != NULL) {
		if (msg->kind == FAR_GREP_MATCH) {
			for (size_t i = 0; i < msg->count; ++i) {
				CHECK(seen < 4);
				CHECK(msg->lines[i].line_num == expect[seen].line);
				CHECK(msg->lines[i].match_off == expect[seen].off);
				CHECK(msg->lines[i].match_len == 2);
				CHECK(strcmp(msg->lines[i].content, expect[seen].text) == 0);
				++seen;
			}
		}
		grep_msg_release(msg);
	}
	CHECK(seen == 4);
	free(C.find);
	C.find = strdup("a\nb");
	C.find_len = 3;
	jstr_memmem_comp(&C.twoway, C.find, C.find_len);
	jstr_ty spanning = JSTR_INIT;
	(void)jstr_append_len_j(&spanning, "a\nb", 3);
	sent_matches = 0;
	scan_content("f", 1, &spanning);
	batch_flush();
	CHECK(pipeline_grep_msg_try_recv(0) == NULL);
	jstr_free_j(&spanning);
	jstr_free_j(&content);
	cfg_clear();
	grep_cfg_ty *stop = calloc(1, sizeof *stop);
	CHECK(stop != NULL);
	stop->kind = GREP_CFG_STOP;
	CHECK(pipeline_grep_cfg_send(0, stop) == 0);
	pipeline_shutdown();
	SPEC_SYMBOL(grep_worker_thread);
	UNIT_DONE();
}
