#include "unit_harness.h"
#include "../../../../src/vim.c"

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

static int
unit_key(char c, jstr_ty *buf, size_t *cursor, size_t *field, size_t fields)
{
	int redraw = 0;
	int recompile = 0;
	return vim_handle_key(c, buf, cursor, field, &redraw, &recompile, fields);
}

static void
unit_motion(const char *initial, size_t cursor, char op, char motion)
{
	jstr_ty buf = JSTR_INIT;
	size_t cursors[2] = { cursor, 0 };
	size_t field = 0;
	unit_jset(&buf, initial);
	vim_set_state(VIM_NORMAL);
	(void)unit_key(op, &buf, cursors, &field, 2);
	CHECK(vim_state() == (op == 'd' ? VIM_OP_D : VIM_OP_C));
	(void)unit_key(motion, &buf, cursors, &field, 2);
	CHECK(cursors[0] <= buf.size);
	unit_jfree(&buf);
}

static void
unit_operator_null(char op, char motion)
{
	size_t cursors[2] = { 0, 0 };
	size_t field = 0;
	vim_set_state(VIM_NORMAL);
	(void)unit_key(op, NULL, cursors, &field, 2);
	(void)unit_key(motion, NULL, cursors, &field, 2);
	CHECK(cursors[0] == 0);
}

int
main(void)
{
	jstr_ty buf = JSTR_INIT;
	size_t cursors[2] = { 0, 0 };
	size_t field = 0;
	int redraw = 0;
	int recompile = 0;

	vim_set_insert_mode(1);
	CHECK(vim_handle_key('x', &buf, cursors, &field, &redraw, &recompile, 2) == 0);
	CHECK(vim_state() == VIM_INSERT);
	CHECK(vim_is_insert_mode() == 1);

	unit_jset(&buf, "abc def");
	vim_set_state(VIM_NORMAL);
	cursors[0] = 0;
	(void)unit_key('h', &buf, cursors, &field, 2);
	CHECK(cursors[0] == 0);
	cursors[0] = 2;
	(void)unit_key('h', &buf, cursors, &field, 2);
	CHECK(cursors[0] == 1);
	(void)unit_key('l', &buf, cursors, &field, 2);
	CHECK(cursors[0] == 2);
	cursors[0] = buf.size - 1;
	(void)unit_key('l', &buf, cursors, &field, 2);
	CHECK(cursors[0] == buf.size - 1);
	cursors[0] = 1;
	(void)unit_key('a', &buf, cursors, &field, 2);
	CHECK(cursors[0] == 2 && vim_state() == VIM_INSERT);

	vim_set_state(VIM_NORMAL);
	(void)unit_key('A', &buf, cursors, &field, 2);
	CHECK(cursors[0] == buf.size && vim_state() == VIM_INSERT);
	vim_set_state(VIM_NORMAL);
	(void)unit_key('I', &buf, cursors, &field, 2);
	CHECK(cursors[0] == 0 && vim_state() == VIM_INSERT);
	vim_set_state(VIM_NORMAL);
	cursors[0] = 2;
	(void)unit_key('$', &buf, cursors, &field, 2);
	CHECK(cursors[0] == buf.size - 1);
	vim_set_state(VIM_NORMAL);
	(void)unit_key('0', &buf, cursors, &field, 2);
	CHECK(cursors[0] == 0);

	vim_set_state(VIM_NORMAL);
	(void)unit_key('j', &buf, cursors, &field, 2);
	CHECK(field == 1);
	(void)unit_key('j', &buf, cursors, &field, 2);
	CHECK(field == 0);
	(void)unit_key('k', &buf, cursors, &field, 2);
	CHECK(field == 1);
	field = 0;

	vim_set_state(VIM_NORMAL);
	cursors[0] = buf.size;
	(void)unit_key('x', &buf, cursors, &field, 2);
	CHECK(cursors[0] < buf.size);
	(void)unit_key('x', &buf, cursors, &field, 2);
	(void)unit_key('X', &buf, cursors, &field, 2);
	cursors[0] = 0;
	(void)unit_key('X', &buf, cursors, &field, 2);
	CHECK(cursors[0] == 0);

	vim_set_state(VIM_NORMAL);
	(void)unit_key('w', &buf, cursors, &field, 2);
	(void)unit_key('b', &buf, cursors, &field, 2);
	(void)unit_key('D', &buf, cursors, &field, 2);
	vim_set_state(VIM_NORMAL);
	(void)unit_key('C', &buf, cursors, &field, 2);
	CHECK(vim_state() == VIM_INSERT);
	vim_set_state(VIM_NORMAL);
	(void)unit_key('q', &buf, cursors, &field, 2);

	unit_jset(&buf, "one.two three");
	vim_set_state(VIM_NORMAL);
	cursors[0] = 3;
	(void)unit_key('w', &buf, cursors, &field, 2);
	CHECK(cursors[0] == 4);
	(void)unit_key('b', &buf, cursors, &field, 2);
	CHECK(cursors[0] == 3);
	CHECK(get_word_forward(NULL, 3) == 0);
	CHECK(get_word_backward(NULL, 3) == 0);
	CHECK(get_word_forward(&buf, buf.size) == buf.size);
	CHECK(get_word_backward(&buf, 0) == 0);

	unit_motion("one two three", 4, 'd', 'd');
	unit_motion("one two three", 4, 'd', 'w');
	unit_motion("one two three", 4, 'd', 'b');
	unit_motion("one two three", 4, 'd', '0');
	unit_motion("one two three", 4, 'd', '$');
	unit_motion("one two three", 4, 'd', 'q');
	unit_motion("one two three", 4, 'c', 'c');
	unit_motion("one two three", 4, 'c', 'w');
	unit_motion("one two three", 4, 'c', 'b');
	unit_motion("one two three", 4, 'c', '0');
	unit_motion("one two three", 4, 'c', '$');
	unit_motion("one two three", 4, 'c', 'q');

	unit_operator_null('d', 'd');
	unit_operator_null('d', 'w');
	unit_operator_null('d', 'b');
	unit_operator_null('d', '0');
	unit_operator_null('d', '$');
	unit_operator_null('c', 'c');
	unit_operator_null('c', 'w');
	unit_operator_null('c', 'b');
	unit_operator_null('c', '0');
	unit_operator_null('c', '$');

	jstr_ty empty = JSTR_INIT;
	cursors[0] = 0;
	vim_set_state(VIM_NORMAL);
	(void)unit_key('l', &empty, cursors, &field, 2);
	(void)unit_key('$', &empty, cursors, &field, 2);
	(void)unit_key('x', &empty, cursors, &field, 2);
	(void)unit_key('X', &empty, cursors, &field, 2);
	(void)unit_key('w', &empty, cursors, &field, 2);
	(void)unit_key('b', &empty, cursors, &field, 2);
	(void)unit_key('D', &empty, cursors, &field, 2);
	(void)unit_key('C', &empty, cursors, &field, 2);
	unit_jfree(&empty);

	vim_set_state(VIM_NORMAL);
	(void)unit_key('a', NULL, cursors, &field, 2);
	(void)unit_key('A', NULL, cursors, &field, 2);
	(void)unit_key('$', NULL, cursors, &field, 2);
	(void)unit_key('l', NULL, cursors, &field, 2);
	(void)unit_key('x', NULL, cursors, &field, 2);
	(void)unit_key('X', NULL, cursors, &field, 2);
	(void)unit_key('w', NULL, cursors, &field, 2);
	(void)unit_key('b', NULL, cursors, &field, 2);
	(void)unit_key('D', NULL, cursors, &field, 2);
	(void)unit_key('C', NULL, cursors, &field, 2);

	delete_range(NULL, 0, 1);
	unit_jset(&buf, "abcdef");
	delete_range(&buf, 2, 2);
	delete_range(&buf, 9, 10);
	delete_range(&buf, 1, 99);
	CHECK(buf.size == 1 && buf.data[0] == 'a');
	unit_jfree(&buf);

	vim_set_state(VIM_OP_D);
	vim_cancel_pending();
	CHECK(vim_state() == VIM_NORMAL);
	vim_set_state(VIM_OP_C);
	vim_cancel_pending();
	CHECK(vim_state() == VIM_NORMAL);
	CHECK(vim_state() == VIM_NORMAL);

	SPEC_SYMBOL(vim_handle_key);
	UNIT_DONE();
}
