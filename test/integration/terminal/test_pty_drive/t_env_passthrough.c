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
    "t_env_passthrough() {\n"
    "\ttd=$1\n"
    "\tpdrive --prog /bin/sh --rc \"$td/rc\" --env MYVAR=hello42 --out \"$td/out\" --timeout 3 -- -c 'echo $MYVAR'\n"
    "\tsleep 0.3\n"
    "\tout=$(cat \"$td/out\" 2>/dev/null)\n"
    "\tcase \"$out\" in\n"
    "\t\t*hello42*) echo PASS > \"$td/result\" ;;\n"
    "\t\t*) echo \"FAIL: out=[$out], expected hello42\" > \"$td/result\" ;;\n"
    "\tesac\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_env_passthrough \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_env_passthrough_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_env_passthrough", case_script);
}
