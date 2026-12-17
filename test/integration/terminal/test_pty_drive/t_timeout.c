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
    "t_timeout() {\n"
    "\ttd=$1\n"
    "\tpdrive --prog sleep --rc \"$td/rc\" --timeout 1 -- 999\n"
    "\tr=$(cat \"$td/rc\" 2>/dev/null)\n"
    "\t[ \"$r\" = \"sig:15\" ] && echo PASS > \"$td/result\" || echo \"FAIL: rc=$r, expected sig:15 (child killed at deadline)\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_timeout \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_timeout_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_timeout", case_script);
}
