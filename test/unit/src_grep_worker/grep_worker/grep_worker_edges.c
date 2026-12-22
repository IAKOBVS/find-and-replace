#include "unit_harness.h"
#include <stdlib.h>

static int fail_malloc;
static int fail_calloc;
static int fail_realloc;

static void *
unit_malloc(size_t size)
{
	if (fail_malloc)
		return NULL;
	return malloc(size);
}

static void *
unit_calloc(size_t count, size_t size)
{
	if (fail_calloc)
		return NULL;
	return calloc(count, size);
}

static void *
unit_realloc(void *ptr, size_t size)
{
	if (fail_realloc)
		return NULL;
	return realloc(ptr, size);
}

#define malloc unit_malloc
#define calloc unit_calloc
#define realloc unit_realloc
#include "../../../../src/grep_worker.c"
#undef malloc
#undef calloc
#undef realloc

int
main(void)
{
	/* Include/exclude regex compilation and matching in cfg_compile/cfg_accept. */
	grep_cfg_ty msg;
	memset(&msg, 0, sizeof msg);
	msg.find = strdup("ab");
	msg.find_len = 2;
	msg.include = strdup("a.*");
	msg.include_len = 3;
	msg.exclude = strdup("z$");
	msg.exclude_len = 2;
	msg.limit = (size_t)-1;
	cfg_compile(&msg);
	CHECK(C.ready == 1);
	CHECK(C.have_inc == 1 && C.have_exc == 1);
	CHECK(cfg_accept("abc", 3) == 1);
	CHECK(cfg_accept("bbb", 3) == 0);
	CHECK(cfg_accept("dir/abc", 7) == 1);
	CHECK(cfg_accept("az", 2) == 0);
	cfg_clear();

	/* Regex find compilation failure clears READY. */
	memset(&msg, 0, sizeof msg);
	msg.find = strdup("[");
	msg.find_len = 1;
	msg.use_regex = 1;
	msg.limit = (size_t)-1;
	cfg_compile(&msg);
	CHECK(C.ready == 0);
	cfg_clear();

	/* scan_content bails out when the configuration is not ready or rejected. */
	jstr_ty content = JSTR_INIT;
	(void)jstr_append_len_j(&content, "a\n", 2);
	C.ready = 0;
	scan_content("f", 1, &content);
	C.ready = 1;
	C.files = strdup("nope");
	C.files_len = 4;
	scan_content("f", 1, &content);
	free(C.files);
	C.files = NULL;
	C.files_len = 0;

	/* scan_content stops at the match limit. */
	C.find = strdup("a");
	C.find_len = 1;
	C.limit = 0;
	C.use_regex = 0;
	jstr_memmem_comp(&C.twoway, C.find, C.find_len);
	sent_matches = 0;
	scan_content("f", 1, &content);
	CHECK(sent_matches == 0);
	free(C.find);
	C.find = NULL;
	C.find_len = 0;
	C.limit = (size_t)-1;
	jstr_free_j(&content);

	/* send_one_match dies instead of dropping the match when the block cannot be allocated. */
	UNIT_EXPECT_EXIT(EXIT_FAILURE, {
		fail_malloc = 1;
		send_one_match("f", 1, 1, "d", 1, 0, 1, 1);
	});
	fail_malloc = 0;

	/* grep_msg_alloc dies on allocation failure. */
	UNIT_EXPECT_EXIT(EXIT_FAILURE, {
		fail_calloc = 1;
		d_worker = 0;
		(void)grep_msg_alloc();
	});

	/* cache_add dies when the cache array or the name cannot be allocated. */
	UNIT_EXPECT_EXIT(EXIT_FAILURE, {
		fail_realloc = 1;
		cache = NULL;
		cache_size = 0;
		cache_cap = 0;
		jstr_ty c = JSTR_INIT;
		(void)cache_add("f", 1, 0, 0, &c);
	});
	UNIT_EXPECT_EXIT(EXIT_FAILURE, {
		fail_malloc = 1;
		cache = calloc(32, sizeof *cache);
		cache_size = 0;
		cache_cap = 32;
		jstr_ty c = JSTR_INIT;
		(void)cache_add("f", 1, 0, 0, &c);
	});

	/* handle_result error and empty-output paths. */
	d_worker = 0;
	far_result_ty *err_res = calloc(1, sizeof *err_res);
	CHECK(err_res != NULL);
	err_res->pr.err = 1;
	handle_result(err_res);
	CHECK(data_seen == 1);
	far_result_ty *empty_res = calloc(1, sizeof *empty_res);
	CHECK(empty_res != NULL);
	empty_res->pr.err = 0;
	empty_res->pr.out = NULL;
	handle_result(empty_res);
	CHECK(data_seen == 2);

	/* handle_result caches and scans a successful result. */
	C.find = strdup("a");
	C.find_len = 1;
	C.limit = (size_t)-1;
	C.ready = 1;
	C.use_regex = 0;
	jstr_memmem_comp(&C.twoway, C.find, C.find_len);
	cache = NULL;
	cache_size = 0;
	cache_cap = 0;
	sent_matches = 0;
	far_result_ty *ok_res = calloc(1, sizeof *ok_res);
	CHECK(ok_res != NULL);
	ok_res->path = strdup("f");
	ok_res->path_len = 1;
	ok_res->pr.st.st_size = 3;
	ok_res->pr.st.st_mode = 0600;
	ok_res->pr.out = malloc(sizeof *ok_res->pr.out);
	CHECK(ok_res->path != NULL && ok_res->pr.out != NULL);
	*ok_res->pr.out = (jstr_ty)JSTR_INIT;
	(void)jstr_append_len_j(ok_res->pr.out, "ab\n", 3);
	handle_result(ok_res);
	CHECK(cache_size == 1);
	for (size_t i = 0; i < cache_size; ++i) {
		free(cache[i].fname);
		jstr_free_j(&cache[i].content);
	}
	free(cache);
	cache = NULL;
	cache_size = 0;
	cache_cap = 0;
	free(C.find);
	C.find = NULL;
	C.find_len = 0;

	/* Worker log: missing env var and unopenable path are ignored. */
	unsetenv("FAR_GREP_WORKER_LOG");
	grep_worker_log_start();
	setenv("FAR_GREP_WORKER_LOG", "/nonexistent-far-dir/grep.log", 1);
	grep_worker_log_start();
	unsetenv("FAR_GREP_WORKER_LOG");

	SPEC_SYMBOL(scan_content);
	SPEC_SYMBOL(handle_result);
	UNIT_DONE();
}
