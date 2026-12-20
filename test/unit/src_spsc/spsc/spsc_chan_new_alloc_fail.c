#include "unit_harness.h"
#include <stdlib.h>
#include "../../../../include/spsc.h"

static int fail_malloc;
static int fail_calloc;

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

#define malloc unit_malloc
#define calloc unit_calloc
#include "../../../../src/spsc.c"
#undef malloc
#undef calloc

int
main(void)
{
	fail_malloc = 1;
	CHECK(spsc_chan_new(4) == NULL);
	fail_malloc = 0;
	fail_calloc = 1;
	CHECK(spsc_chan_new(4) == NULL);
	fail_calloc = 0;
	spsc_chan_ty *c = spsc_chan_new(4);
	CHECK(c != NULL);
	spsc_chan_free(c);
	SPEC_SYMBOL(spsc_chan_new);
	UNIT_DONE();
}
