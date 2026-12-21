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
    "t_grep_conflict_i() {\n"
    "\ttd=$1\n"
    "\tprintf 'x\\n' | \"$PROG\" x y --grep -i > /dev/null 2>&1\n"
    "\trc=$?\n"
    "\tprintf 'x\\n' > \"$td/f\"\n"
    "\t\"$PROG\" x y --grep -i \"$td/f\" > /dev/null 2>&1\n"
    "\trc_file=$?\n"
    "\tif [ \"$rc\" -eq 2 ] && [ \"$rc_file\" -eq 2 ]; then echo PASS > \"$td/result\"; else echo \"FAIL: --grep with -i should exit 2 (rc=$rc rc_file=$rc_file)\" > \"$td/result\"; fi\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_grep_conflict_i \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_grep_conflict_i_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_grep_conflict_i", case_script);
}
