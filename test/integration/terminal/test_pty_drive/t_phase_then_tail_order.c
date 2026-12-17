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
    "\t\"$PDRV\" \"$@\" >/dev/null 2>&1\n"
    "}\n"
    "\n"
    "t_phase_then_tail_order() {\n"
    "\ttd=$1\n"
    "\tpdrive --prog /bin/cat --rc \"$td/rc\" --out \"$td/out\" --delay 50 --phase 41 --tail 'B\\x0a' --timeout 5\n"
    "\tsleep 0.5\n"
    "\tout=$(cat \"$td/out\" 2>/dev/null)\n"
    "\tcase \"$out\" in\n"
    "\t\t*AB*) echo PASS > \"$td/result\" ;;\n"
    "\t\t*) echo \"FAIL: out=[$out], expected AB (phase then tail)\" > \"$td/result\" ;;\n"
    "\tesac\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_phase_then_tail_order \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_phase_then_tail_order_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_phase_then_tail_order", case_script);
}
