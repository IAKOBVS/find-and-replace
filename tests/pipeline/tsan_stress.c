/* SPDX-License-Identifier: MIT */
/* Copyright (c) 2023-2026 James Tirta Halim <tirtajames45 at gmail dot com> */

#include "../../include/pipeline.h"
#include "../../include/common.h"

#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

global_ty G = { .output_mode = OUT_STDOUT };

#define CHECK(cond)                                                            \
	do {                                                                   \
		if (!(cond)) {                                                 \
			fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__,        \
			        __LINE__, #cond);                          \
			return 1;                                              \
		}                                                              \
	} while (0)

#define STRESS_FILES 6

static int
set_content(jstr_ty *j, const char *s)
{
	jstr_empty_j(j);
	return !jstr_chk(jstr_append_len_j(j, s, strlen(s)));
}

static int
check_file(const char *path)
{
	char buf[16];
	int fd = open(path, O_RDONLY);
	if (fd < 0)
		return 0;
	ssize_t n = read(fd, buf, sizeof buf);
	close(fd);
	return n == 3 && memcmp(buf, "xx\n", 3) == 0;
}

static int
run_round(size_t round, size_t workers, jstr_twoway_ty *twoway)
{
	root_ctx_ty root;
	args_ty args;
	file_ty files[STRESS_FILES];
	const file_ty *file_ptrs[STRESS_FILES];
	char names[STRESS_FILES][PATH_MAX];
	long pid = (long)getpid();
	int ret = 1;
	size_t i;

	memset(&root, 0, sizeof root);
	memset(&args, 0, sizeof args);
	memset(files, 0, sizeof files);
	for (i = 0; i < STRESS_FILES; ++i) {
		snprintf(names[i], sizeof names[i],
		         "/tmp/far-tsan-stress-%ld-%zu-%zu", pid, round, i);
		unlink(names[i]);
		files[i].fname = names[i];
		files[i].fname_len = strlen(names[i]);
		if (!set_content(&files[i].content, "aa\n"))
			goto cleanup;
		files[i].content_size = files[i].content.size;
		file_ptrs[i] = &files[i];
	}

	root.kind = FAR_ROOT_MEM;
	root.mem_files = file_ptrs;
	root.mem_count = STRESS_FILES;
	root.a = &args;
	root.t = twoway;
	args.confirm_phase = CONFIRM_NONE;
	args.find = "a";
	args.find_len = 1;
	args.rplc = "x";
	args.rplc_len = 1;
	args.t = twoway;
	G.mode = MODE_COMPILED;
	G.output_mode = OUT_STDOUT;
	G.n = (size_t)-1;

	pipeline_set_workers(workers);
	if (pipeline_start() != 0)
		goto cleanup;
	if (pipeline_ui_ack_send(0) != 0 || pipeline_ui_ack_recv() != 0) {
		pipeline_shutdown();
		goto cleanup;
	}
	if (pipeline_run(&root) != JSTR_RET_SUCC) {
		pipeline_shutdown();
		goto cleanup;
	}
	pipeline_shutdown();

	CHECK(atomic_load(&root.jobs_done) == STRESS_FILES);
	CHECK(atomic_load(&root.prod_errs) == 0);
	CHECK(atomic_load(&root.eos_sent) == true);
	CHECK(atomic_load(&root.phase) == ROOT_DONE);
	for (i = 0; i < STRESS_FILES; ++i)
		CHECK(check_file(names[i]));
	ret = 0;
cleanup:
	for (i = 0; i < STRESS_FILES; ++i) {
		jstr_free_j(&files[i].content);
		unlink(names[i]);
	}
	return ret;
}

int
main(int argc, char **argv)
{
	jstr_twoway_ty twoway;
	int rounds = argc > 1 ? atoi(argv[1]) : 20;
	int round;

	if (rounds < 1)
		rounds = 1;
	if (rounds > 100)
		rounds = 100;
	memset(&twoway, 0, sizeof twoway);
	jstr_memmem_comp(&twoway, "a", 1);
	pipeline_shutdown();
	for (round = 0; round < rounds; ++round)
		CHECK(run_round((size_t)round, (size_t)(round % 4) + 1, &twoway) == 0);
	pipeline_shutdown();
	printf("tsan-stress: %d rounds, all checks passed\n", rounds);
	return 0;
}
