/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "#!/bin/bash\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_backup_content_identity() {\n"
    "\ttd=$1; printf 'original content\\nsecond line\\n' > \"$td/f\"\n"
    "\t\"$PROG\" original replaced -i.bak \"$td/f\" > /dev/null 2>&1\n"
    "\tcmp -s \"$td/f.bak\" <(printf 'original content\\nsecond line\\n') && [ \"$(cat \"$td/f\")\" = \"$(printf 'replaced content\\nsecond line')\" ] && echo PASS > \"$td/result\" || echo \"FAIL: backup content mismatch\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_backup_content_identity \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_backup_content_identity_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_backup_content_identity", case_script);
}
