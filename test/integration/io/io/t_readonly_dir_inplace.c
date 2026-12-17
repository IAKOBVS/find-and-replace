/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "#!/bin/bash\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_readonly_dir_inplace() {\n"
    "\ttd=$1; mkdir \"$td/rodir\"; printf 'content\\n' > \"$td/rodir/f\"\n"
    "\tchmod 0555 \"$td/rodir\"\n"
    "\trc=0; \"$PROG\" content replaced -i \"$td/rodir/f\" > /dev/null 2>&1 || rc=$?\n"
    "\tchmod 0755 \"$td/rodir\"\n"
    "\t[ \"$rc\" -ne 0 ] && echo PASS > \"$td/result\" || echo \"FAIL: read-only dir in-place should error (rc=$rc)\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_readonly_dir_inplace \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_readonly_dir_inplace_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_readonly_dir_inplace", case_script);
}
