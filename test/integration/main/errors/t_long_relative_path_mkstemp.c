/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_long_relative_path_mkstemp() {\n"
    "\ttd=$1; mkdir -p \"$td/a\"; printf 'zzz\\n' > \"$td/f\"\n"
    "\tP=\"$td/a/../\"\n"
    "\twhile [ ${#P} -lt 4088 ]; do P=\"$P\"\"a/../\"; done\n"
    "\tP=\"$P\"\"f\"\n"
    "\trc=0; msg=$(\"$PROG\" zzz ZZZ -i \"$P\" 2>&1) || rc=$?\n"
    "\t[ \"$rc\" -ne 0 ] && printf '%s\\n' \"$msg\" | grep -q 'too large' && echo PASS > \"$td/result\" || echo \"FAIL: rc=$rc pathlen=${#P} msg=[$(printf '%s' \"$msg\" | head -c 120)]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_long_relative_path_mkstemp \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_long_relative_path_mkstemp_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_long_relative_path_mkstemp", case_script);
}
