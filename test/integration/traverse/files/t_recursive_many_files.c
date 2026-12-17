/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_recursive_many_files() {\n"
    "\ttd=$1\n"
    "\tfor n in $(seq 1 50); do\n"
    "\t\tprintf 'content\\n' > \"$td/file$n.txt\"\n"
    "\tdone\n"
    "\t\"$PROG\" content replaced -i \"$td/file\"*.txt > /dev/null 2>&1\n"
    "\tallok=1\n"
    "\tfor n in $(seq 1 50); do\n"
    "\t\t[ \"$(cat \"$td/file$n.txt\")\" = 'replaced' ] || allok=0\n"
    "\tdone\n"
    "\t[ \"$allok\" -eq 1 ] && echo PASS > \"$td/result\" || echo \"FAIL: not all 50 files replaced\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_recursive_many_files \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_recursive_many_files_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_recursive_many_files", case_script);
}
