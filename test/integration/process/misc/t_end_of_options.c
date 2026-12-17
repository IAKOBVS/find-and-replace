/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "#!/bin/bash\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_end_of_options() {\n"
    "\ttd=$1; printf 'match\\n' > \"$td/f.txt\"; printf 'match\\n' > \"$td/f.c\"\n"
    "\t\"$PROG\" match replaced -i --exclude '\\.txt$' \"$td/f.txt\" \"$td/f.c\" 2>/dev/null\n"
    "\tct=$(cat \"$td/f.txt\"); cc=$(cat \"$td/f.c\")\n"
    "\t[ \"$ct\" = 'match' ] && [ \"$cc\" = 'replaced' ] && echo PASS > \"$td/result\" || echo \"FAIL: txt [$ct] c [$cc]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_end_of_options \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_end_of_options_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_end_of_options", case_script);
}
