/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_l_flag_cli() {\n"
    "\ttd=$1\n"
    "\tprintf 'foo\\n' > \"$td/f\"\n"
    "\tout=$(\"$PROG\" foo bar -l -i \"$td/f\" 2>/dev/null)\n"
    "\trc=$?\n"
    "\tcontent=$(cat \"$td/f\")\n"
    "\tif [ \"$rc\" -eq 0 ] && [ \"$content\" = 'bar' ] && printf '%s' \"$out\" | grep -q \"$td/f\"; then\n"
    "\t\techo PASS > \"$td/result\"\n"
    "\telse\n"
    "\t\techo \"FAIL: rc=$rc content=[$content] out=[$out]\" > \"$td/result\"\n"
    "\tfi\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_l_flag_cli \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_l_flag_cli_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_l_flag_cli", case_script);
}
