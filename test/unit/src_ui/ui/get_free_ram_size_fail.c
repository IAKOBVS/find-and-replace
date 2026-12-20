#include "unit_harness.h"

static int fail_open;
static int fail_read;

static int
unit_open(const char *path, int flags, ...)
{
	if (fail_open)
		return -1;
	return open(path, flags);
}

static ssize_t
unit_read(int fd, void *buf, size_t size)
{
	if (fail_read)
		return 0;
	return read(fd, buf, size);
}

#define open unit_open
#define read unit_read
#include "../../../../src/ui.c"
#undef open
#undef read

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
	fail_open = 1;
	CHECK(get_free_ram_size() == FREE_RAM_FALLBACK);
	fail_open = 0;
	fail_read = 1;
	CHECK(get_free_ram_size() == FREE_RAM_FALLBACK);
	fail_read = 0;
	CHECK(get_free_ram_size() > 0);
	SPEC_SYMBOL(get_free_ram_size);
	UNIT_DONE();
}
