/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "#!/bin/bash\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_stdin_large_regex() {\n"
    "\ttd=$1; input=$(awk 'BEGIN{for(i=0;i<5000;i++) printf \"x\"}')\n"
    "\tout=$(printf '%s\\n' \"$input\" | \"$PROG\" x y -Rg 2>/dev/null)\n"
    "\texpected=$(awk 'BEGIN{for(i=0;i<5000;i++) printf \"y\"}')\n"
    "\t[ \"$out\" = \"$expected\" ] && echo PASS > \"$td/result\" || echo \"FAIL: large regex size mismatch (outlen=${#out} explen=${#expected})\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_stdin_large_regex \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_stdin_large_regex_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_stdin_large_regex", case_script);
}
