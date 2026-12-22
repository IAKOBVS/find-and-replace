/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    FAR_CASE_ROOT
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_single_newline() {\n"
    "\ttd=$1\n"
    "\tprintf '\\n' | \"$PROG\" x y -R -E > \"$td/out1\" 2>/dev/null\n"
    "\tprintf 'a\\n' | \"$PROG\" x y -R -E > \"$td/out2\" 2>/dev/null\n"
    "\tprintf '\\n' | \"$PROG\" '^$' '' -R -E > \"$td/out3\" 2>/dev/null\n"
    "\tif [ \"$(wc -c < \"$td/out1\")\" -eq 1 ] && [ \"$(od -An -c \"$td/out1\")\" = '  \\n' ] &&\n"
    "\t   [ \"$(wc -c < \"$td/out2\")\" -eq 2 ] && [ \"$(cat \"$td/out2\")\" = 'a' ] &&\n"
    "\t   [ \"$(wc -c < \"$td/out3\")\" -eq 1 ]; then\n"
    "\t\techo PASS > \"$td/result\"\n"
    "\telse\n"
    "\t\techo \"FAIL: out1=[$(od -An -c \"$td/out1\")] out2=[$(od -An -c \"$td/out2\")] out3=[$(od -An -c \"$td/out3\")]\" > \"$td/result\"\n"
    "\tfi\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_single_newline \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_single_newline_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_single_newline", case_script);
}
