/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_readonly_file_recursive() {\n"
    "\ttd=$1; mkdir -p \"$td/d\"; printf 'aa\\n' > \"$td/d/readable\"; printf 'bb\\n' > \"$td/d/unreadable\"; chmod 000 \"$td/d/unreadable\"\n"
    "\trc=0; \"$PROG\" a A -i -r \"$td/d\" > /dev/null 2>&1 || rc=$?\n"
    "\tchmod 644 \"$td/d/unreadable\"\n"
    "\t[ \"$rc\" -ne 0 ] && echo PASS > \"$td/result\" || echo \"FAIL: recursive traversal over unreadable file should error (rc=$rc)\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_readonly_file_recursive \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_readonly_file_recursive_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_readonly_file_recursive", case_script);
}
