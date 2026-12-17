/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_empty_file_regex_anchors() {\n"
    "\ttd=$1\n"
    "\tprintf '\\n' > \"$td/emptyline\"\n"
    "\t\"$PROG\" '^$' 'EMPTY' -i -R \"$td/emptyline\" 2>/dev/null\n"
    "\tcontent=$(cat \"$td/emptyline\")\n"
    "\t[ \"$content\" = 'EMPTY' ] && echo PASS > \"$td/result\" || echo \"FAIL: expected [EMPTY] got [$content]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_empty_file_regex_anchors \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_empty_file_regex_anchors_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_empty_file_regex_anchors", case_script);
}
