/* SPDX-License-Identifier: MIT */
/* Deliberate crash children for FAR_ASSERT failure arms.
 *
 * The coverage variant compiles production code with ENABLE_ASSERTS; the
 * coverage script exports FAR_EXPECT_ASSERTS=1 so this case only runs there
 * (a normal build has no asserts and would just corrupt state).
 *
 * Each child installs a SIGABRT handler that exits with status 134. exit()
 * (rather than _exit()) lets gcov flush the child's counters, so the failed
 * assertion branch is recorded in the report. */
#include "pipeline_core_case.h"

#include "../../../../include/process.h"
#include "../../../../include/spsc.h"

#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

#define ASSERT_EXIT_STATUS 134

static void
on_abort(int sig)
{
	(void)sig;
	exit(ASSERT_EXIT_STATUS);
}

static int
expect_abort(void (*body)(void))
{
	const pid_t pid = fork();
	if (pid < 0)
		return 0;
	if (pid == 0) {
		signal(SIGABRT, on_abort);
		body();
		_exit(0);
	}
	int status = 0;
	while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
		;
	return WIFEXITED(status) && WEXITSTATUS(status) == ASSERT_EXIT_STATUS;
}

static void
body_pipeline_run_null(void)
{
	(void)pipeline_run(NULL);
}

static void
body_process_job_null_result(void)
{
	process_job(NULL, NULL, NULL, 0, NULL, NULL, 0, NULL, 0, CONFIRM_NONE, NULL);
}

static void
body_process_thread_bad_worker(void)
{
	(void)process_thread((void *)(uintptr_t)99999);
}

static void
body_spsc_send_head_past_tail(void)
{
	spsc_chan_ty *const ch = spsc_chan_new(4);
	if (ch == NULL)
		return;
	atomic_store_explicit(&ch->head, 2, memory_order_relaxed);
	atomic_store_explicit(&ch->tail, 1, memory_order_relaxed);
	(void)spsc_chan_send(ch, NULL);
}

static void
body_spsc_recv_head_past_tail(void)
{
	spsc_chan_ty *const ch = spsc_chan_new(4);
	if (ch == NULL)
		return;
	atomic_store_explicit(&ch->head, 2, memory_order_relaxed);
	atomic_store_explicit(&ch->tail, 1, memory_order_relaxed);
	(void)spsc_chan_recv(ch);
}

static void
body_spsc_try_recv_over_cap(void)
{
	spsc_chan_ty *const ch = spsc_chan_new(4);
	if (ch == NULL)
		return;
	atomic_store_explicit(&ch->head, 0, memory_order_relaxed);
	atomic_store_explicit(&ch->tail, ch->cap + 1, memory_order_relaxed);
	(void)spsc_chan_try_recv(ch);
}

int
pipeline_unit_assert_children_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	int before = integration_failures;
	if (getenv("FAR_EXPECT_ASSERTS") == NULL)
		return 0;
	CHECK(expect_abort(body_pipeline_run_null));
	CHECK(expect_abort(body_process_job_null_result));
	CHECK(expect_abort(body_process_thread_bad_worker));
	CHECK(expect_abort(body_spsc_send_head_past_tail));
	CHECK(expect_abort(body_spsc_recv_head_past_tail));
	CHECK(expect_abort(body_spsc_try_recv_over_cap));
	return integration_failures != before;
}
