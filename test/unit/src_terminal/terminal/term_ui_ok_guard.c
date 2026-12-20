#include "unit_harness.h"
#include "../../../../src/terminal.c"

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
	const int saved = dup(STDOUT_FILENO);
	CHECK(saved >= 0);
	const int full = open("/dev/full", O_WRONLY);
	CHECK(full >= 0);
	CHECK(dup2(full, STDOUT_FILENO) >= 0);
	close(full);
	(void)fputc('x', stdout);
	(void)fflush(stdout);
	CHECK(ui_ok() == 0);
	term_clear_screen();
	term_home();
	term_clear_line_end();
	term_clear_down();
	term_show_cursor();
	term_hide_cursor();
	term_move_cursor(1, 1);
	term_clear_and_home();
	clearerr(stdout);
	CHECK(dup2(saved, STDOUT_FILENO) >= 0);
	close(saved);
	SPEC_SYMBOL(term_clear_screen);
	SPEC_SYMBOL(term_home);
	SPEC_SYMBOL(term_clear_line_end);
	SPEC_SYMBOL(term_clear_down);
	SPEC_SYMBOL(term_show_cursor);
	SPEC_SYMBOL(term_hide_cursor);
	SPEC_SYMBOL(term_move_cursor);
	UNIT_DONE();
}
