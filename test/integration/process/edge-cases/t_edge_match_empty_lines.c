/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "#!/bin/bash\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_edge_match_empty_lines() {\n"
    "\ttd=$1; out=$(printf '\\n\\n' | \"$PROG\" '^$' 'EMPTY' -REg 2>/dev/null)\n"
    "\texpected=$(printf 'EMPTY\\nEMPTY\\n')\n"
    "\t[ \"$out\" = \"$expected\" ] && echo PASS > \"$td/result\" || echo \"FAIL: multi-line mismatch expected [$(printf '%b' \"$expected\" | cat -A)] got [$(printf '%s' \"$out\" | cat -A)]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_edge_match_empty_lines \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_edge_match_empty_lines_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_edge_match_empty_lines", case_script);
}
