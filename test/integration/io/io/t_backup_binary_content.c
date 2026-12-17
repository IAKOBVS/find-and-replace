/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "#!/bin/bash\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_backup_binary_content() {\n"
    "\ttd=$1; printf 'abc\\x00def\\n' > \"$td/f\"\n"
    "\t\"$PROG\" def xyz -i.bak \"$td/f\" > /dev/null 2>&1\n"
    "\t[ ! -e \"$td/f.bak\" ] && [ \"$(tr '\\0' '0' < \"$td/f\")\" = 'abc0def' ] && echo PASS > \"$td/result\" || echo \"FAIL: binary file should be skipped (bak exists: $([ -e \"$td/f.bak\" ] && echo yes || echo no), file [$(tr '\\0' '0' < \"$td/f\")])\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_backup_binary_content \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_backup_binary_content_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_backup_binary_content", case_script);
}
