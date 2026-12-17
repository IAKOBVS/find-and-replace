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
    "t_confirm_interactive_controls_fixed() {\n"
    "\ttd=$1; printf 'hello world\\n' > \"$td/f\"\n"
    "\t# Short preview must not push the controls down with it: on a 24-row\n"
    "\t# screen the control block is anchored so Find (field 0) sits at row\n"
    "\t# 18 and the last field ends on row 24. Assert the render jumps the\n"
    "\t# cursor to the [INSERT] row (16) and to the Find field (18;17).\n"
    "\tpdrive --winsize 24x80 --tail '\\r' --tail 'n\\n' -- hello HI -c -i \"$td/f\"\n"
    "\tif grep -q '\\[16;1H' \"$td/out\" && grep -q '\\[18;17H' \"$td/out\"; then\n"
    "\t\techo PASS > \"$td/result\"\n"
    "\telse\n"
    "\t\techo \"FAIL: controls not pinned to bottom. out=[$(cat \"$td/out\")]\" > \"$td/result\"\n"
    "\tfi\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_confirm_interactive_controls_fixed \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_confirm_interactive_controls_fixed_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_confirm_interactive_controls_fixed", case_script);
}
