/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "#!/bin/bash\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_inplace_readonly_file_nobackup() {\n"
    "\ttd=$1; printf 'content\\n' > \"$td/f\"; chmod 0444 \"$td/f\"\n"
    "\t\"$PROG\" content replaced -i \"$td/f\" 2>/dev/null; chmod 0644 \"$td/f\"\n"
    "\t[ \"$(cat \"$td/f\")\" = 'replaced' ] && echo PASS > \"$td/result\" || echo \"FAIL: expected [replaced] got [$(cat \"$td/f\")]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_inplace_readonly_file_nobackup \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_inplace_readonly_file_nobackup_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_inplace_readonly_file_nobackup", case_script);
}
