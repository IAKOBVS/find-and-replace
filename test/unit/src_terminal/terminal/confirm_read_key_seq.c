#define _GNU_SOURCE 1
#include "unit_harness.h"
#include "../../../../src/terminal.c"

#include "../../include/io.h"
#include "../../include/pipeline.h"
#include "../../include/process.h"
#include "../../include/procfs.h"
#include "../../include/spsc.h"
#include "../../include/ui.h"
#include "../../include/vim.h"

static int unit_master = -1;

static void
unit_pty_stdin(void)
{
	unit_master = posix_openpt(O_RDWR | O_NOCTTY);
	CHECK(unit_master >= 0);
	CHECK(grantpt(unit_master) == 0);
	CHECK(unlockpt(unit_master) == 0);
	const char *name = ptsname(unit_master);
	CHECK(name != NULL);
	const int slave = open(name, O_RDWR | O_NOCTTY);
	CHECK(slave >= 0);
	struct termios tio;
	if (tcgetattr(slave, &tio) == 0) {
		cfmakeraw(&tio);
		(void)tcsetattr(slave, TCSANOW, &tio);
	}
	CHECK(dup2(slave, STDIN_FILENO) >= 0);
	close(slave);
}

static void
unit_feed(const char *bytes, size_t len)
{
	CHECK(write(unit_master, bytes, len) == (ssize_t)len);
}

static confirm_key_ty
unit_next(const char *bytes, size_t len, char *out)
{
	unit_feed(bytes, len);
	return confirm_read_key(out);
}

int
main(void)
{
	unit_pty_stdin();
	char c = 0;

	CHECK(unit_next("\r", 1, &c) == KEY_ENTER && c == '\r');
	CHECK(unit_next("\n", 1, &c) == KEY_CTRL_J);
	CHECK(unit_next("\v", 1, &c) == KEY_CTRL_K);
	CHECK(unit_next("\t", 1, &c) == KEY_TAB);
	CHECK(unit_next("\177", 1, &c) == KEY_BACKSPACE);
	CHECK(unit_next("\b", 1, &c) == KEY_BACKSPACE);
	CHECK(unit_next("\025", 1, &c) == KEY_CTRL_U);
	CHECK(unit_next("\003", 1, &c) == KEY_CTRL_C);
	CHECK(unit_next("\004", 1, &c) == KEY_CTRL_D);
	CHECK(unit_next("a", 1, &c) == KEY_CHAR && c == 'a');
	CHECK(unit_next("\001", 1, &c) == KEY_NONE);
	CHECK(unit_next("\200", 1, &c) == KEY_NONE);

	esc_char_pending = 0;
	CHECK(unit_next("\033j", 2, &c) == KEY_ALT_J);
	CHECK(unit_next("\033K", 2, &c) == KEY_ALT_K);
	CHECK(unit_next("\033[Z", 3, &c) == KEY_SHIFT_TAB);
	CHECK(unit_next("\033[A", 3, &c) == KEY_UP);
	CHECK(unit_next("\033[B", 3, &c) == KEY_DOWN);
	CHECK(unit_next("\033[D", 3, &c) == KEY_LEFT);
	CHECK(unit_next("\033[C", 3, &c) == KEY_RIGHT);
	CHECK(unit_next("\033[3~", 4, &c) == KEY_DELETE);
	CHECK(unit_next("\033[9", 3, &c) == KEY_NONE);
	CHECK(unit_next("\033[3", 3, &c) == KEY_NONE);
	CHECK(unit_next("\033[", 2, &c) == KEY_NONE);
	CHECK(unit_next("\033x", 2, &c) == KEY_CHAR && c == 'x');
	CHECK(esc_char_pending == 1);
	CHECK(unit_next("\033", 1, &c) == KEY_ESC);

	close(unit_master);
	unit_master = -1;
	CHECK(confirm_read_key(&c) == KEY_NONE);

	SPEC_SYMBOL(confirm_read_key);
	UNIT_DONE();
}
