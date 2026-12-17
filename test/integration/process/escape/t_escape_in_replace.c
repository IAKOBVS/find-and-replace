/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_escape_in_replace() {\n"
    "\ttd=$1; out=$(printf 'hello\\n' | \"$PROG\" hello 'x\\ny' 2>/dev/null)\n"
    "\tprintf '%s' \"$out\" > \"$td/out\"\n"
    "\tprintf 'x\\ny' > \"$td/exp\"\n"
    "\tcmp -s \"$td/out\" \"$td/exp\" && echo PASS > \"$td/result\" || echo \"FAIL: expected [x<NL>y] got [$(printf '%s' \"$out\" | tr '\\n' '.')]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_escape_in_replace \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_escape_in_replace_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_escape_in_replace", case_script);
}
