/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "#!/bin/bash\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_stdout_multi_file() {\n"
    "\ttd=$1; printf 'hello\\n' > \"$td/f1\"; printf 'world\\n' > \"$td/f2\"\n"
    "\tout=$(\"$PROG\" hello hi \"$td/f1\" \"$td/f2\" 2>/dev/null)\n"
    "\t[ \"$out\" = \"$(printf 'hi\\nworld\\n')\" ] && echo PASS > \"$td/result\" || echo \"FAIL: expected [hi\\nworld\\n] got [$out]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_stdout_multi_file \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_stdout_multi_file_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_stdout_multi_file", case_script);
}
