/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "#!/bin/bash\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_large_text_file_processed() {\n"
    "\ttd=$1\n"
    "\ti=0; : > \"$td/f\"\n"
    "\twhile [ $i -lt 200 ]; do printf 'hello world\\n' >> \"$td/f\"; i=$((i + 1)); done\n"
    "\t[ \"$(wc -c < \"$td/f\")\" -gt 1024 ] || { echo \"FAIL: fixture too small\" > \"$td/result\"; return; }\n"
    "\t\"$PROG\" hello goodbye -i -g \"$td/f\" > /dev/null 2>&1\n"
    "\tleft=$(grep -c hello \"$td/f\")\n"
    "\t[ \"$left\" = 0 ] && echo PASS > \"$td/result\" || echo \"FAIL: >1KiB text file skipped (hello left: [$left])\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_large_text_file_processed \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_large_text_file_processed_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_large_text_file_processed", case_script);
}
