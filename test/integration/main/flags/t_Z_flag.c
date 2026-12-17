/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_Z_flag() {\n"
    "\ttd=$1; out=$(printf 'a\\nb\\n' | \"$PROG\" '^b' 'B' -RZ 2>/dev/null)\n"
    "\tcase \"$out\" in\n"
    "\t\t\"$(printf 'a\\nB')\"|\"$(printf 'a\\nB\\n')\") echo PASS > \"$td/result\" ;;\n"
    "\t\t*) echo \"FAIL: Z flag expected [a.B] got [$(printf '%s' \"$out\" | tr '\\n' '.')]\" > \"$td/result\" ;;\n"
    "\tesac\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_Z_flag \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_Z_flag_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_Z_flag", case_script);
}
