/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "#!/bin/bash\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_backup_empty_file() {\n"
    "\ttd=$1; printf 'content\\n' > \"$td/f\"\n"
    "\t\"$PROG\" content '' -i.bak \"$td/f\" > /dev/null 2>&1\n"
    "\tcmp -s \"$td/f.bak\" <(printf 'content\\n') && [ \"$(wc -c < \"$td/f\")\" -eq 1 ] && echo PASS > \"$td/result\" || echo \"FAIL: expected file=just-newline with backup\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_backup_empty_file \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_backup_empty_file_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_backup_empty_file", case_script);
}
