/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_recursive_include_exclude_dash_fname() {\n"
    "\ttd=$1; mkdir -p \"$td/sub\"\n"
    "\tprintf 'findme\\n' > \"$td/sub/-f.txt\"\n"
    "\tprintf 'findme\\n' > \"$td/sub/g.txt\"\n"
    "\t\"$PROG\" findme found -i -r --include '\\.txt$' --exclude '^-' \"$td/sub\" 2>/dev/null\n"
    "\tf=$(cat \"$td/sub/-f.txt\" 2>/dev/null)\n"
    "\tg=$(cat \"$td/sub/g.txt\" 2>/dev/null)\n"
    "\t[ \"$f\" = 'findme' ] && [ \"$g\" = 'found' ] && echo PASS > \"$td/result\" || echo \"FAIL: -f [$f] g [$g]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_recursive_include_exclude_dash_fname \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_recursive_include_exclude_dash_fname_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_recursive_include_exclude_dash_fname", case_script);
}
