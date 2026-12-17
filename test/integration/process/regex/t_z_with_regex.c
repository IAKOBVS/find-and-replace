/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_z_with_regex() {\n"
    "\ttd=$1; out=$(printf 'hello\\nworld\\n' | \"$PROG\" 'hello$' 'HI' -Rz 2>/dev/null)\n"
    "\tcase \"$out\" in\n"
    "\t\t\"$(printf 'hello\\nworld')\"|\"$(printf 'hello\\nworld\\n')\") echo PASS > \"$td/result\" ;;\n"
    "\t\t*) echo \"FAIL: z+regex expected unchanged got [$(printf '%s' \"$out\" | tr '\\n' '.')]\" > \"$td/result\" ;;\n"
    "\tesac\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_z_with_regex \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_z_with_regex_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_z_with_regex", case_script);
}
