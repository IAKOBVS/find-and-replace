/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_single_char_filename() {\n"
    "\ttd=$1\n"
    "\tcd \"$td\" || exit 1\n"
    "\tprintf 'x\\n' > a\n"
    "\tout=$(\"$PROG\" x y a 2>/dev/null)\n"
    "\t[ \"$out\" = 'y' ] && echo PASS > \"$td/result\" || echo \"FAIL: out=[$out]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_single_char_filename \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_single_char_filename_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_single_char_filename", case_script);
}
