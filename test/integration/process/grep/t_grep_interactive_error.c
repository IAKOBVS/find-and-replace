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
    "# An unreadable file makes Stage D deliver a grep error message while the\n"
    "# TUI is still live (current root set), then Enter exits normally.\n"
    "t_grep_interactive_error() {\n"
    "\ttd=$1\n"
    "\tmkdir -p \"$td/dir\"\n"
    "\tprintf 'hit one\\n' > \"$td/dir/ok\"\n"
    "\tprintf 'hit two\\n' > \"$td/dir/bad\"\n"
    "\tchmod 000 \"$td/dir/bad\"\n"
    "\tpdrive --phase 0d@1500 --tail '' -- hit x --grep -r \"$td/dir\"\n"
    "\trc=$(cat \"$td/rc\" 2>/dev/null)\n"
    "\tchmod 644 \"$td/dir/bad\"\n"
    "\tcase \"$rc\" in\n"
    "\t\t0|1|2) echo PASS > \"$td/result\" ;;\n"
    "\t\t*) echo \"FAIL: rc=$rc\" > \"$td/result\" ;;\n"
    "\tesac\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_grep_interactive_error \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_grep_interactive_error_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_grep_interactive_error", case_script);
}
