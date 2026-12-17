/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_readonly_dir_plain_i() {\n"
    "\ttd=$1; mkdir -p \"$td/rd\"; printf 'qq\\n' > \"$td/rd/f\"\n"
    "\tchmod 555 \"$td/rd\"\n"
    "\trc=0; msg=$(\"$PROG\" q Q -i \"$td/rd/f\" 2>&1) || rc=$?\n"
    "\tchmod 755 \"$td/rd\"\n"
    "\tnow=$(cat \"$td/rd/f\")\n"
    "\t[ \"$rc\" -ne 0 ] && [ \"$now\" = 'qq' ] && printf '%s\\n' \"$msg\" | grep -q 'temporarily write' && echo PASS > \"$td/result\" || echo \"FAIL: rc=$rc now=[$now] msg=[$msg]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_readonly_dir_plain_i \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_readonly_dir_plain_i_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_readonly_dir_plain_i", case_script);
}
