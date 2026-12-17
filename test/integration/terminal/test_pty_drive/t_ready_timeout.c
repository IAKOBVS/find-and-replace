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
    "pdrive() {\n"
    "\t\"$PDRV\" \"$@\" >/dev/null 2>&1\n"
    "}\n"
    "\n"
    "t_ready_timeout() {\n"
    "\ttd=$1\n"
    "\tpdrive --prog /bin/sh --rc \"$td/rc\" --ready NEVER_APPEARS --ready-timeout 1 --timeout 5 -- -c 'sleep 60'\n"
    "\tr=$(cat \"$td/rc\" 2>/dev/null)\n"
    "\t[ \"$r\" = \"sig:15\" ] && echo PASS > \"$td/result\" || echo \"FAIL: rc=$r, expected sig:15 (ready timeout kills child)\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_ready_timeout \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_ready_timeout_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_ready_timeout", case_script);
}
