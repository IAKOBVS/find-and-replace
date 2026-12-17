/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_readonly_file_direct() {\n"
    "\ttd=$1; printf 'alpha\\n' > \"$td/f\"; orig=$(cat \"$td/f\")\n"
    "\tchmod 000 \"$td/f\"\n"
    "\trc=0; msg=$(\"$PROG\" alpha ALPHA -i \"$td/f\" 2>&1) || rc=$?\n"
    "\tchmod 644 \"$td/f\"\n"
    "\tnow=$(cat \"$td/f\")\n"
    "\t[ \"$rc\" -ne 0 ] && [ \"$now\" = \"$orig\" ] && printf '%s\\n' \"$msg\" | grep -Fq \"$td/f\" && echo PASS > \"$td/result\" || echo \"FAIL: rc=$rc now=[$now] msg=[$msg]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_readonly_file_direct \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_readonly_file_direct_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_readonly_file_direct", case_script);
}
