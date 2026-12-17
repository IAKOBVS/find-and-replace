/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "#!/bin/bash\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_edge_replacement_longer_than_buffer() {\n"
    "\ttd=$1\n"
    "\tout=$(printf 'x\\n' | \"$PROG\" 'x' '0123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789' 2>/dev/null)\n"
    "\t[ \"$out\" = '0123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789' ] && echo PASS > \"$td/result\" || echo \"FAIL: long replacement string failed\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_edge_replacement_longer_than_buffer \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_edge_replacement_longer_than_buffer_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_edge_replacement_longer_than_buffer", case_script);
}
