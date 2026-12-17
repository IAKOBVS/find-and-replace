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
    "t_grep_dash_stdin_placeholder() {\n"
    "\ttd=$1\n"
    "\tprintf 'match one\\n' > \"$td/f1\"; printf 'match three\\n' > \"$td/f2\"\n"
    "\tprintf 'match two\\n' > \"$td/sin\"\n"
    "\t\"$PROG\" match M --grep \"$td/f1\" - \"$td/f2\" < \"$td/sin\" > \"$td/out\" 2>/dev/null\n"
    "\trc=$?\n"
    "\texp=\"$td/f1:1:match one\n"
    "1:match two\n"
    "$td/f2:1:match three\"\n"
    "\tout=$(strip_ansi < \"$td/out\")\n"
    "\t[ \"$rc\" -eq 0 ] && [ \"$out\" = \"$exp\" ] && echo PASS > \"$td/result\" || echo \"FAIL: rc=$rc out=[$out] exp=[$exp]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_grep_dash_stdin_placeholder \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_grep_dash_stdin_placeholder_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_grep_dash_stdin_placeholder", case_script);
}
