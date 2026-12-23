#include "unit_harness.h"

static int unit_tty = 1;

int
unit_isatty(int fd)
{
	(void)fd;
	return unit_tty;
}

#define isatty unit_isatty
#include "../../../../src/pipeline.c"
#undef isatty

static void
unit_setup(void)
{
	memset(&P, 0, sizeof P);
	CHECK(spsc_chan_init(&P.ui_cmd, P.ui_cmd_slots, PIPELINE_UI_DEPTH) == 0);
	CHECK(spsc_chan_init(&P.ui_ack, P.ui_ack_slots, PIPELINE_UI_DEPTH) == 0);
	CHECK(spsc_chan_init(&P.cmd, P.cmd_slots, PIPELINE_CMD_DEPTH) == 0);
	atomic_store_explicit(&pipe_life, PIPE_RUNNING, memory_order_release);
}

int
main(void)
{
	root_ctx_ty root;
	G.mode = MODE_GREP;
	G.grep_collect = 1;

	unit_setup();
	spsc_chan_close(&P.ui_cmd);
	memset(&root, 0, sizeof root);
	CHECK(pipeline_run(&root) == JSTR_RET_ERR);

	unit_setup();
	spsc_chan_close(&P.cmd);
	memset(&root, 0, sizeof root);
	CHECK(pipeline_run(&root) == JSTR_RET_ERR);
	free(pipeline_ui_cmd_try_recv());

	unit_setup();
	spsc_chan_close(&P.ui_ack);
	memset(&root, 0, sizeof root);
	CHECK(pipeline_run(&root) == JSTR_RET_ERR);
	free(pipeline_ui_cmd_try_recv());

	unit_setup();
	CHECK(pipeline_ui_ack_send(atomic_load_explicit(&root_gen, memory_order_relaxed) + 1, 1) == 0);
	memset(&root, 0, sizeof root);
	CHECK(pipeline_run(&root) == JSTR_RET_ERR);
	free(pipeline_ui_cmd_try_recv());

	unit_setup();
	CHECK(pipeline_ui_ack_send(atomic_load_explicit(&root_gen, memory_order_relaxed) + 1, 0) == 0);
	memset(&root, 0, sizeof root);
	CHECK(pipeline_run(&root) == JSTR_RET_SUCC);
	free(pipeline_ui_cmd_try_recv());

	/* Plain path: a closed command queue also reports an error. */
	unit_setup();
	spsc_chan_close(&P.cmd);
	G.mode = 0;
	G.grep_collect = 0;
	memset(&root, 0, sizeof root);
	CHECK(pipeline_run(&root) == JSTR_RET_ERR);

	atomic_store_explicit(&pipe_life, PIPE_STOPPED, memory_order_release);
	G.mode = 0;
	G.grep_collect = 0;
	SPEC_SYMBOL(pipeline_run);
	UNIT_DONE();
}
