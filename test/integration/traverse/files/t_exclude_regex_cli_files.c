/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_exclude_regex_cli_files() {\n"
    "\ttd=$1; printf 'aaa\\n' > \"$td/a.txt\"; printf 'aaa\\n' > \"$td/b.c\"\n"
    "\t\"$PROG\" aaa REPLACED -i --exclude '\\.txt$' \"$td/a.txt\" \"$td/b.c\" 2>/dev/null\n"
    "\tta=$(cat \"$td/a.txt\"); tb=$(cat \"$td/b.c\")\n"
    "\t[ \"$ta\" = 'aaa' ] && [ \"$tb\" = 'REPLACED' ] && echo PASS > \"$td/result\" || echo \"FAIL: a [$ta] b [$tb]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_exclude_regex_cli_files \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_exclude_regex_cli_files_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_exclude_regex_cli_files", case_script);
}
