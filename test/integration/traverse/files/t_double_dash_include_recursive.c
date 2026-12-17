/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_double_dash_include_recursive() {\n"
    "\ttd=$1; mkdir -p \"$td/sub\"\n"
    "\tprintf 'match\\n' > \"$td/sub/a.txt\"\n"
    "\tprintf 'match\\n' > \"$td/sub/b.c\"\n"
    "\t\"$PROG\" match replaced -i -r --include '\\.txt$' \"$td/sub\" 2>/dev/null\n"
    "\ttxt=$(cat \"$td/sub/a.txt\" 2>/dev/null)\n"
    "\tc=$(cat \"$td/sub/b.c\" 2>/dev/null)\n"
    "\t[ \"$txt\" = 'replaced' ] && [ \"$c\" = 'match' ] && echo PASS > \"$td/result\" || echo \"FAIL: txt [$txt] c [$c]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_double_dash_include_recursive \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_double_dash_include_recursive_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_double_dash_include_recursive", case_script);
}
