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
    "t_interactive_arrows() {\n"
    "\ttd=$1\n"
    "\tgood=1\n"
    "\t# up, down, right, left, right (restore cursor), shift-tab, delete, shift-tab,\n"
    "\t# down, down (back to Find), type X -> find \"helloX\"\n"
    "\tprintf 'helloX world\\n' > \"$td/f1\"\n"
    "pdrive --phase 1b5b41 --phase 1b5b42@150 --phase 1b5b43@150 --phase 1b5b44@150 --phase 1b5b43@150 --phase 1b5b5a@150 --phase 1b5b337e@150 --phase 1b5b5a@150 --phase 1b5b42@150 --phase 1b5b42@150 --phase 58@150 --phase 0d --tail 'y\\n' -- 'hello' 'replacement' -c -i \"$td/f1\"\n"
    "\t[ \"$(cat \"$td/f1\")\" = 'replacement world' ] || good=0\n"
    "\t# ESC 0 then Delete key in normal mode deletes first char -> find \"ello\"\n"
    "\tprintf 'hello world\\n' > \"$td/f2\"\n"
    "pdrive --phase 1b --phase 30@150 --phase 1b5b337e@150 --phase 0d --tail 'y\\n' -- 'hello' 'replacement' -c -i \"$td/f2\"\n"
    "\t[ \"$(cat \"$td/f2\")\" = 'hreplacement world' ] || good=0\n"
    "\tif [ \"$good\" -eq 1 ]; then\n"
    "\t\techo PASS > \"$td/result\"\n"
    "\telse\n"
    "\t\techo \"FAIL: f1=[$(cat \"$td/f1\")] f2=[$(cat \"$td/f2\")]\" > \"$td/result\"\n"
    "\tfi\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_interactive_arrows \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_interactive_arrows_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_interactive_arrows", case_script);
}
