/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "#!/bin/bash\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_regex_email_parse() {\n"
    "\ttd=$1; out=$(printf 'user@domain.com\\n' | \"$PROG\" '^([a-z]+)@([a-z]+)\\.([a-z]+)$' 'User=\\\\1 Domain=\\\\2 TLD=\\\\3' -RE 2>/dev/null)\n"
    "\t[ \"$out\" = 'User=user Domain=domain TLD=com' ] && echo PASS > \"$td/result\" || echo \"FAIL: expected [User=user Domain=domain TLD=com] got [$out]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_regex_email_parse \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_regex_email_parse_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_regex_email_parse", case_script);
}
