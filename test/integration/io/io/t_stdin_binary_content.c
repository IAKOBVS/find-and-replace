/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "#!/bin/bash\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_stdin_binary_content() {\n"
    "\ttd=$1\n"
    "\tprintf 'abc\\x00def' | \"$PROG\" abc xyz -g 2>/dev/null > \"$td/out\"\n"
    "\tprintf 'xyz\\x00def\\n' > \"$td/exp\"\n"
    "\tcmp -s \"$td/out\" \"$td/exp\" && echo PASS > \"$td/result\" || echo \"FAIL: binary content mismatch\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_stdin_binary_content \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_stdin_binary_content_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_stdin_binary_content", case_script);
}
