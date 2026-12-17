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
    "# Regression: regex grep sliced the buffer at a zero-length line but the\n"
    "# regex engine was given the NUL-terminated buffer position, so it matched\n"
    "# into later lines and produced offsets larger than the line. That underflowed\n"
    "# ui_format_grep_line's tail length and corrupted the heap.\n"
    "t_grep_regex_empty_lines() {\n"
    "\ttd=$1\n"
    "\tprintf 'foo\\n\\nbar\\n' > \"$td/f\"\n"
    "\trc=0\n"
    "\tout=$(\"$PROG\" '.' x -R --grep -j 1 \"$td/f\" 2>/dev/null) || rc=$?\n"
    "\tout=$(printf '%s\\n' \"$out\" | strip_ansi)\n"
    "\tn=$(printf '%s\\n' \"$out\" | grep -c . || true)\n"
    "\tif [ \"$rc\" -eq 0 ] && [ \"$n\" -eq 2 ] && \\\n"
    "\t   printf '%s\\n' \"$out\" | grep -qF 'foo' && \\\n"
    "\t   printf '%s\\n' \"$out\" | grep -qF 'bar'; then\n"
    "\t\techo PASS > \"$td/result\"\n"
    "\telse\n"
    "\t\techo \"FAIL: rc=$rc out=[$out]\" > \"$td/result\"\n"
    "\tfi\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_grep_regex_empty_lines \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_grep_regex_empty_lines_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_grep_regex_empty_lines", case_script);
}
