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
    "t_basic_echo() {\n"
    "\ttd=$1\n"
    "\tpdrive --prog /bin/echo --rc \"$td/rc\" -- echo hello\n"
    "\tr=$(cat \"$td/rc\" 2>/dev/null)\n"
    "\t[ \"$r\" = \"0\" ] && echo PASS > \"$td/result\" || echo \"FAIL: rc=$r, expected 0\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_basic_echo \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_basic_echo_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_basic_echo", case_script);
}
