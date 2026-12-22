#include "unit_harness.h"
#include "../../include/pipeline.h"

static int unit_return_sends;

static int
unit_return_try_send(size_t worker, far_grep_msg_ty *msg)
{
	(void)worker;
	(void)msg;
	++unit_return_sends;
	return 0;
}

#define pipeline_grep_msg_return_try_send unit_return_try_send
#include "../../../../src/grep_worker.c"
#undef pipeline_grep_msg_return_try_send

#include "../../include/io.h"
#include "../../include/process.h"
#include "../../include/procfs.h"
#include "../../include/spsc.h"
#include "../../include/ui.h"
#include "../../include/vim.h"

int
main(void)
{
	d_worker = 0;
	grep_msg_release(NULL);
	CHECK(unit_return_sends == 0);
	far_grep_msg_ty *msg = calloc(1, sizeof *msg);
	CHECK(msg != NULL);
	grep_msg_release(msg);
	CHECK(unit_return_sends == 0);
	SPEC_SYMBOL(grep_msg_release);
	UNIT_DONE();
}
