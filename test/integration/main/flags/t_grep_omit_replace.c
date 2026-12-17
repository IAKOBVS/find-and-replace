/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "# REPLACE argument can be omitted when --grep is used; argv[2] is a flag.\n"
    "t_grep_omit_replace() {\n"
    "\ttd=$1\n"
    "\tprintf 'test line\\nfoo bar\\n' > \"$td/in\"\n"
    "\tout=$(\"$PROG\" 't' -r --grep \"$td/in\" 2>/dev/null | strip_ansi)\n"
    "\trc=$?\n"
    "\tif [ \"$rc\" -eq 0 ] && printf '%s\\n' \"$out\" | grep -q 'test line'; then\n"
    "\t\techo PASS > \"$td/result\"\n"
    "\telse\n"
    "\t\techo \"FAIL: rc=$rc out=[$out]\" > \"$td/result\"\n"
    "\tfi\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_grep_omit_replace \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_grep_omit_replace_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_grep_omit_replace", case_script);
}
