/* Audit repro: an invalid motion after a vim operator falls through and is
 * executed as a normal-mode command. In vim/nvim `dx` cancels the operator
 * and leaves the buffer unchanged; here 'x' deletes a character. */
#include "vim.h"

#include <stdio.h>

int
main(void)
{
	vim_set_insert_mode(0);
	jstr_ty buf = { 0 };
	if (jstr_chk(jstr_append_len_j(&buf, "abc", 3))) {
		fprintf(stderr, "out of memory\n");
		return 2;
	}
	size_t cursors[1] = { 1 };
	size_t field = 0;
	int redraw = 0;
	int recompile = 0;
	vim_handle_key('d', &buf, cursors, &field, &redraw, &recompile, 1);
	vim_handle_key('x', &buf, cursors, &field, &redraw, &recompile, 1);
	printf("after 'd' then 'x': buffer=\"%s\" size=%zu cursor=%zu\n", buf.data ? buf.data : "", buf.size, cursors[0]);
	const int changed = buf.size != 3;
	jstr_free_j(&buf);
	if (changed) {
		printf("REPRODUCED: invalid motion 'x' was executed after 'd'\n");
		return 0;
	}
	printf("NOT REPRODUCED: buffer unchanged\n");
	return 1;
}
