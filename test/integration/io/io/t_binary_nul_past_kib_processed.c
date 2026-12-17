/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "#!/bin/bash\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_binary_nul_past_kib_processed() {\n"
    "\ttd=$1\n"
    "\ti=0; : > \"$td/f\"\n"
    "\twhile [ $i -lt 500 ]; do printf 'aaaaaaaa\\n' >> \"$td/f\"; i=$((i + 1)); done\n"
    "\tprintf '\\x00def\\n' >> \"$td/f\"\n"
    "\t\"$PROG\" def xyz -i \"$td/f\" > /dev/null 2>&1\n"
    "\tgrep -q xyz \"$td/f\" && echo PASS > \"$td/result\" || echo \"FAIL: late-NUL file was skipped\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_binary_nul_past_kib_processed \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_binary_nul_past_kib_processed_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_binary_nul_past_kib_processed", case_script);
}
