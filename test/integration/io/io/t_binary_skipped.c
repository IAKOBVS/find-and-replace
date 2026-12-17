/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "#!/bin/bash\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_binary_skipped() {\n"
    "\ttd=$1\n"
    "\tprintf 'abc\\x00def' > \"$td/f.xyz\"\n"
    "\t\"$PROG\" abc xyz -i \"$td/f.xyz\" > /dev/null 2>&1\n"
    "\tc=$(tr '\\0' '.' < \"$td/f.xyz\")\n"
    "\t[ \"$c\" = 'abc.def' ] && echo PASS > \"$td/result\" || echo \"FAIL: expected [abc.def] got [$c]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_binary_skipped \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_binary_skipped_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_binary_skipped", case_script);
}
