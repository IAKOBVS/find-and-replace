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
    "t_vim_insert_motions() {\n"
    "\ttd=$1\n"
    "\tgood=1\n"
    "\t# I: insert at home -> find \"Xhello\"\n"
    "\tprintf 'Xhello world\\n' > \"$td/f1\"\n"
    "pdrive --phase 1b --phase 49@150 --phase 58 --phase 0d --tail 'y\\n' -- 'hello' 'R' -c -i \"$td/f1\"\n"
    "\t[ \"$(cat \"$td/f1\")\" = 'R world' ] || good=0\n"
    "\t# A: insert at end -> find \"helloX\"\n"
    "\tprintf 'helloX world\\n' > \"$td/f2\"\n"
    "pdrive --phase 1b --phase 41@150 --phase 58 --phase 0d --tail 'y\\n' -- 'hello' 'R' -c -i \"$td/f2\"\n"
    "\t[ \"$(cat \"$td/f2\")\" = 'R world' ] || good=0\n"
    "\t# 0 l i: insert at cursor 1 -> find \"hXello\"\n"
    "\tprintf 'hXello world\\n' > \"$td/f3\"\n"
    "pdrive --phase 1b --phase 30@150 --phase 6c --phase 69 --phase 58 --phase 0d --tail 'y\\n' -- 'hello' 'R' -c -i \"$td/f3\"\n"
    "\t[ \"$(cat \"$td/f3\")\" = 'R world' ] || good=0\n"
    "\t# 0 l a: append after cursor -> find \"heXllo\"\n"
    "\tprintf 'heXllo world\\n' > \"$td/f4\"\n"
    "pdrive --phase 1b --phase 30@150 --phase 6c --phase 61 --phase 58 --phase 0d --tail 'y\\n' -- 'hello' 'R' -c -i \"$td/f4\"\n"
    "\t[ \"$(cat \"$td/f4\")\" = 'R world' ] || good=0\n"
    "\tif [ \"$good\" -eq 1 ]; then\n"
    "\t\techo PASS > \"$td/result\"\n"
    "\telse\n"
    "\t\techo \"FAIL: f1=[$(cat \"$td/f1\")] f2=[$(cat \"$td/f2\")] f3=[$(cat \"$td/f3\")] f4=[$(cat \"$td/f4\")]\" > \"$td/result\"\n"
    "\tfi\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_vim_insert_motions \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_vim_insert_motions_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_vim_insert_motions", case_script);
}
