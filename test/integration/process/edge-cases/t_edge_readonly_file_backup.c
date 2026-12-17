/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "#!/bin/bash\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_edge_readonly_file_backup() {\n"
    "\ttd=$1; printf 'content\\n' > \"$td/f\"; chmod 0444 \"$td/f\"\n"
    "\t\"$PROG\" content replaced -i.bak \"$td/f\" > /dev/null 2>&1\n"
    "\trc=$?; chmod 0644 \"$td/f\"\n"
    "\t[ \"$rc\" -eq 0 ] && cmp -s \"$td/f.bak\" <(printf 'content\\n') && [ \"$(cat \"$td/f\")\" = 'replaced' ] && echo PASS > \"$td/result\" || echo \"FAIL: read-only with backup failed (rc=$rc)\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_edge_readonly_file_backup \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_edge_readonly_file_backup_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_edge_readonly_file_backup", case_script);
}
