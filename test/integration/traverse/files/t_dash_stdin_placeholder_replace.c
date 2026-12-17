/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_dash_stdin_placeholder_replace() {\n"
    "\ttd=$1; printf 'file one\\n' > \"$td/f1\"; printf 'file three\\n' > \"$td/f2\"\n"
    "\tprintf 'stdin two\\n' > \"$td/sin\"\n"
    "\tout=$(\"$PROG\" one ONE \"$td/f1\" - \"$td/f2\" < \"$td/sin\" 2>/dev/null)\n"
    "\texp='file ONE\n"
    "stdin two\n"
    "file three'\n"
    "\t[ \"$out\" = \"$exp\" ] && echo PASS > \"$td/result\" || echo \"FAIL: out=[$out] exp=[$exp]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_dash_stdin_placeholder_replace \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_dash_stdin_placeholder_replace_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_dash_stdin_placeholder_replace", case_script);
}
