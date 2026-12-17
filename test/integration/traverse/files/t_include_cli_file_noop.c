/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_include_cli_file_noop() {\n"
    "\ttd=$1; printf 'aaa\\n' > \"$td/f.txt\"\n"
    "\t\"$PROG\" aaa replaced -i --include '\\.txt$' \"$td/f.txt\" 2>/dev/null\n"
    "\t[ \"$(cat \"$td/f.txt\")\" = 'replaced' ] && echo PASS > \"$td/result\" || echo \"FAIL: --include on CLI file should be no-op, expected [replaced] got [$(cat \"$td/f.txt\")]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_include_cli_file_noop \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_include_cli_file_noop_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_include_cli_file_noop", case_script);
}
