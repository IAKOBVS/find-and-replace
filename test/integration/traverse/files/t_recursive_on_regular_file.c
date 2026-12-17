/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_recursive_on_regular_file() {\n"
    "\ttd=$1; printf 'findme\\n' > \"$td/f\"\n"
    "\tout=$(\"$PROG\" findme found -r \"$td/f\" 2>/dev/null)\n"
    "\t[ \"$out\" = 'found' ] && echo PASS > \"$td/result\" || echo \"FAIL: -r on regular file expected [found] got [$out]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_recursive_on_regular_file \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_recursive_on_regular_file_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_recursive_on_regular_file", case_script);
}
