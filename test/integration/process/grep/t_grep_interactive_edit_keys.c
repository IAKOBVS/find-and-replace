/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    FAR_CASE_ROOT
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    FAR_CASE_PTY_DRIVER
    "\n"
    "pdrive() {\n"
    "\tuse_ready=1\n"
    "\tfor a in \"$@\"; do\n"
    "\t\tcase \"$a\" in\n"
    "\t\t\t--ready) use_ready=0 ;;\n"
    "\t\t\t--noready) use_ready=0 ;;\n"
    "\t\tesac\n"
    "\tdone\n"
    "\tif [ \"$use_ready\" -eq 1 ]; then\n"
    "\t\tset -- --ready '-- [INSERT] --' \"$@\"\n"
    "\tfi\n"
    "\t\"$PDRV\" --prog \"$PROG\" --out \"$td/out\" --rc \"$td/rc\" \"$@\" >/dev/null 2>&1\n"
    "}\n"
    "\n"
    "strip_ansi() {\n"
    "\tsed 's/\\x1b\\[[0-9;]*m//g'\n"
    "}\n"
    "\n"
    "# Run 1 scrolls a live selection with a short window: Alt-J pushes\n"
    "# scroll_offset up and Alt-K must pull it back down.  Run 2 starts from a\n"
    "# find with no matches so Enter is deferred; cursor Left/Right/Delete, Esc\n"
    "# clamp, vim-normal delete and Ctrl-U then release the deferred Enter.\n"
    "t_grep_interactive_edit_keys() {\n"
    "\ttd=$1\n"
    "\ti=1\n"
    "\twhile [ \"$i\" -le 30 ]; do echo \"hit line $i\"; i=$((i + 1)); done > \"$td/f\"\n"
    "\tpdrive --winsize 10x40 \\\n"
    "\t\t--phase 1b6a@1000 --phase 1b6a --phase 1b6a --phase 1b6a --phase 1b6a --phase 1b6a \\\n"
    "\t\t--phase 1b6b --phase 1b6b --phase 1b6b --phase 1b6b --phase 1b6b --phase 1b6b \\\n"
    "\t\t--phase 0d@300 --tail '' -- hit x --grep \"$td/f\"\n"
    "\trc1=$(cat \"$td/rc\" 2>/dev/null)\n"
    "\tout1=$(strip_ansi < \"$td/out\")\n"
    "\tpdrive --winsize 10x40 \\\n"
    "\t\t--phase 0d --phase 1b5b44 --phase 1b5b44 --phase 1b5b43 --phase 1b5b337e \\\n"
    "\t\t--phase 1b@200 --phase 78@200 --phase 15@400 \\\n"
    "\t\t--tail '' -- zzz x --grep \"$td/f\"\n"
    "\trc2=$(cat \"$td/rc\" 2>/dev/null)\n"
    "\tout2=$(strip_ansi < \"$td/out\")\n"
    "\tif [ \"$rc1\" = 0 ] && [ \"$rc2\" = 0 ] && \\\n"
    "\t   printf '%s\\n' \"$out2\" | grep -qF '[NORMAL]'; then\n"
    "\t\techo PASS > \"$td/result\"\n"
    "\telse\n"
    "\t\techo \"FAIL: rc1=$rc1 rc2=$rc2\" > \"$td/result\"\n"
    "\tfi\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_grep_interactive_edit_keys \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_grep_interactive_edit_keys_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_grep_interactive_edit_keys", case_script);
}
