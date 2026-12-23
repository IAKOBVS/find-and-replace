/* SPDX-License-Identifier: MIT */

#ifndef FAR_PIPELINE_CORE_CASE_H
#define FAR_PIPELINE_CORE_CASE_H

#include "integration_case.h"
#include "../../include/pipeline.h"
#include "../../include/common.h"

#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern global_ty G;

#define CHECK(cond)                                                            \
	do {                                                                   \
		if (!(cond)) {                                                 \
			fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__,        \
			        __LINE__, #cond);                          \
			++integration_failures;                                \
		}                                                              \
	} while (0)

#define STRESS_FILES 6

static int
set_content(jstr_ty *j, const char *s)
{
	jstr_empty_j(j);
	return !jstr_chk(jstr_append_len_j(j, s, strlen(s)));
}

static size_t
read_file(const char *path, char *buf, size_t cap)
{
	int fd = open(path, O_RDONLY);
	if (fd < 0 || cap == 0)
		return 0;
	ssize_t n = read(fd, buf, cap - 1);
	close(fd);
	if (n < 0)
		return 0;
	buf[n] = '\0';
	return (size_t)n;
}

static int
run_mem_root(size_t workers)
{
	root_ctx_ty root;
	args_ty args;
	jstr_twoway_ty twoway;
	file_ty first;
	file_ty second;
	const file_ty *files[2];
	char first_name[PATH_MAX];
	char second_name[PATH_MAX];
	char first_out[64];
	char second_out[64];
	long pid = (long)getpid();
	int ret = 1;

	memset(&root, 0, sizeof root);
	memset(&args, 0, sizeof args);
	memset(&twoway, 0, sizeof twoway);
	memset(&first, 0, sizeof first);
	memset(&second, 0, sizeof second);
	snprintf(first_name, sizeof first_name,
	         "/tmp/far-pipeline-unit-%ld-one", pid);
	snprintf(second_name, sizeof second_name,
	         "/tmp/far-pipeline-unit-%ld-two", pid);
	unlink(first_name);
	unlink(second_name);
	first.fname = first_name;
	first.fname_len = strlen(first_name);
	first.st_mode = 0644;
	second.fname = second_name;
	second.fname_len = strlen(second_name);
	second.st_mode = 0644;
	if (!set_content(&first.content, "ab\nca\n"))
		return 1;
	if (!set_content(&second.content, "aa\n"))
		goto cleanup;
	first.content_size = first.content.size;
	second.content_size = second.content.size;
	files[0] = &first;
	files[1] = &second;
	jstr_memmem_comp(&twoway, "a", 1);

	root.kind = FAR_ROOT_MEM;
	root.mem_files = files;
	root.mem_count = 2;
	root.a = &args;
	root.t = &twoway;
	args.confirm_phase = CONFIRM_NONE;
	args.find = "a";
	args.find_len = 1;
	args.rplc = "x";
	args.rplc_len = 1;
	args.t = &twoway;
	G.mode = MODE_COMPILED;
	G.output_mode = OUT_STDOUT;
	G.n = (size_t)-1;

	pipeline_set_workers(workers);
	if (pipeline_start() != 0)
		goto cleanup;
	if (pipeline_run(&root) != JSTR_RET_SUCC) {
		pipeline_shutdown();
		goto cleanup;
	}
	pipeline_shutdown();

	CHECK(atomic_load(&root.jobs_done) == 2);
	CHECK(atomic_load(&root.prod_errs) == 0);
	CHECK(atomic_load(&root.eos_sent) == true);
	CHECK(atomic_load(&root.phase) == ROOT_DONE);
	CHECK(read_file(first_name, first_out, sizeof first_out) == 6);
	CHECK(read_file(second_name, second_out, sizeof second_out) == 3);
	CHECK(strcmp(first_out, "xb\ncx\n") == 0);
	CHECK(strcmp(second_out, "xx\n") == 0);
	ret = 0;
cleanup:
	jstr_free_j(&first.content);
	jstr_free_j(&second.content);
	unlink(first_name);
	unlink(second_name);
	return ret;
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
		files[i].st_mode = 0644;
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
	if (pipeline_ui_ack_send(0, 0) != 0 || pipeline_ui_ack_recv() != 0) {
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

#endif
