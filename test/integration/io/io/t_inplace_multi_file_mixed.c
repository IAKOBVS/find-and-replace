/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "#!/bin/bash\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_inplace_multi_file_mixed() {\n"
    "\ttd=$1\n"
    "\tprintf 'aaa\\n' > \"$td/f1\"\n"
    "\tprintf 'bbb\\n' > \"$td/f2\"\n"
    "\tprintf 'aaa\\n' > \"$td/f3\"\n"
    "\t\"$PROG\" aaa replaced -i \"$td/f1\" \"$td/f2\" \"$td/f3\" 2>/dev/null\n"
    "\tc1=$(cat \"$td/f1\"); c2=$(cat \"$td/f2\"); c3=$(cat \"$td/f3\")\n"
    "\t[ \"$c1\" = 'replaced' ] && [ \"$c2\" = 'bbb' ] && [ \"$c3\" = 'replaced' ] && echo PASS > \"$td/result\" || echo \"FAIL: f1 [$c1] f2 [$c2] f3 [$c3]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_inplace_multi_file_mixed \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_inplace_multi_file_mixed_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_inplace_multi_file_mixed", case_script);
}
