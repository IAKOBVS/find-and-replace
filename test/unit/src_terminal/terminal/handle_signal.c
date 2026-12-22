#include "unit_harness.h"
#include "../../../../src/terminal.c"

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
	UNIT_EXPECT_EXIT(EXIT_FAILURE, { term_state = TERM_OFF; handle_signal(SIGINT); });
	/* In raw mode the handler must not restore the terminal or exit: it only
	 * records the signal so the TUI loop can restore in normal context. */
	UNIT_EXPECT_EXIT(0, {
		term_state = TERM_RAW;
		signal_received = 0;
		handle_signal(SIGTERM);
		_exit(signal_received == SIGTERM ? 0 : 1);
	});
	/* The handler wakes a poller through the self-pipe. */
	UNIT_EXPECT_EXIT(0, {
		int fds[2];
		if (pipe(fds) != 0)
			_exit(1);
		signal_pipe[0] = fds[0];
		signal_pipe[1] = fds[1];
		term_state = TERM_RAW;
		signal_received = 0;
		handle_signal(SIGQUIT);
		char byte = 0;
		_exit(read(fds[0], &byte, 1) == 1 && signal_received == SIGQUIT ? 0 : 1);
	});
	SPEC_SYMBOL(handle_signal);
	UNIT_DONE();
}
