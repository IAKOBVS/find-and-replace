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
    "# Runs the tool under a pty, feeding --phase hex bytes (default 100ms sleep\n"
    "# before each; @MS overrides) and --tail literal text, capturing pty output to\n"
    "# $td/out and the child outcome (0 / 1 / sig:<N> / timeout) to $td/rc. Waits\n"
    "# for the TUI's '-- [INSERT] --' render by default (--noready disables).\n"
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
    "t_confirm_interactive_include_exclude() {\n"
    "\ttd=$1; mkdir -p \"$td/d\"\n"
    "\tprintf 'hello\\n' > \"$td/d/a.txt\"; printf 'hello\\n' > \"$td/d/b.txt\"; printf 'hello\\n' > \"$td/d/c.c\"\n"
    "\t# 4 tabs to Include, clear, set to \"\\\\.txt$\"; tab to Exclude, clear, set to \"^b\"\n"
    "\tpdrive --tail '\\t\\t\\t\\t\\x15\\.txt$\\t\\x15^b' --tail '\\r' --tail 'y\\n' -- hello HI -c -i -r \"$td/d\"\n"
    "\tta=$(cat \"$td/d/a.txt\"); tb=$(cat \"$td/d/b.txt\"); tc=$(cat \"$td/d/c.c\")\n"
    "\t[ \"$ta\" = 'HI' ] && [ \"$tb\" = 'hello' ] && [ \"$tc\" = 'hello' ] && echo PASS > \"$td/result\" || echo \"FAIL: a [$ta] b [$tb] c [$tc]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_confirm_interactive_include_exclude \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_confirm_interactive_include_exclude_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_confirm_interactive_include_exclude", case_script);
}
