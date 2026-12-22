#include "unit_harness.h"

static int unit_close_fail;

static int
unit_close(int fd)
{
	if (unit_close_fail) {
		unit_close_fail = 0;
		(void)close(fd);
		return -1;
	}
	return close(fd);
}

#define close unit_close
#include "../../../../src/io.c"
#undef close

int
main(void)
{
	char dir[] = "/tmp/far-unit-io-XXXXXX";
	char path[PATH_MAX];
	struct stat st;
	jstr_ty buf = JSTR_INIT;

	CHECK(mkdtemp(dir) != NULL);
	snprintf(path, sizeof path, "%s/f", dir);
	unit_write_file(path, "OLD\n", 4);
	CHECK(xstat(path, &st) == JSTR_RET_SUCC);
	CHECK(jstr_append_len_j(&buf, "NEW\n", 4) == JSTR_RET_SUCC);

	/* close(2) on the temp file fails: line 139. */
	unit_close_fail = 1;
	UNIT_EXPECT_EXIT(EXIT_FAILURE, { io_write_inplace_temp(&buf, path, strlen(path), &st); });

	char command[PATH_MAX + 16];
	snprintf(command, sizeof command, "rm -rf '%s'", dir);
	CHECK(system(command) == 0);
	jstr_free_j(&buf);
	SPEC_SYMBOL(io_write_inplace_temp);
	UNIT_DONE();
}
