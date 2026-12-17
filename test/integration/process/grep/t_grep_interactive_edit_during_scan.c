/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "PDRV=\"$PROG_DIR/tests/pty_drive\"\n"
    "\n"
    "# pdrive [--out FILE] [--rc FILE] [--noready] [--phase HEX[@MS] ...] [--tail TEXT] -- [tool args...]\n"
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
    "# Regression: grep_rescan never recompiled the twoway searcher when the find\n"
    "# string changed in the TUI.  Typing enough chars to cross the twoway\n"
    "# threshold (>2 chars) caused a segfault from stale shift tables.\n"
    "t_grep_interactive_edit_during_scan() {\n"
    "\ttd=$1; mkdir -p \"$td/sub\"\n"
    "\tfor i in 1 2 3 4; do yes 'hit hix' | head -c 200000 > \"$td/sub/f$i\"; done\n"
    "\tpdrive --phase 15 --phase 68@50 --phase 69@50 --phase 78@50 \\\n"
    "\t       --phase 0d@400 --tail '' -- hit x --grep -r \"$td/sub\"\n"
    "\trc=$(cat \"$td/rc\" 2>/dev/null)\n"
    "\tcase \"$rc\" in\n"
    "\t0|1) echo PASS > \"$td/result\" ;;\n"
    "\t*) echo \"FAIL: rc=$rc\" > \"$td/result\" ;;\n"
    "\tesac\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_grep_interactive_edit_during_scan \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_grep_interactive_edit_during_scan_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_grep_interactive_edit_during_scan", case_script);
}
