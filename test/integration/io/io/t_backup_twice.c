/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "#!/bin/bash\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_backup_twice() {\n"
    "\ttd=$1; printf 'first\\n' > \"$td/f\"\n"
    "\t\"$PROG\" first second -i.bak \"$td/f\" > /dev/null 2>&1\n"
    "\tcmp -s \"$td/f.bak\" <(printf 'first\\n') || { echo \"FAIL: first backup corrupted\" > \"$td/result\"; return; }\n"
    "\tprintf 'second\\n' > \"$td/f\"\n"
    "\t\"$PROG\" second third -i.bak2 \"$td/f\" > /dev/null 2>&1\n"
    "\tcmp -s \"$td/f.bak2\" <(printf 'second\\n') || { echo \"FAIL: second backup corrupted\" > \"$td/result\"; return; }\n"
    "\t[ \"$(cat \"$td/f\")\" = 'third' ] && echo PASS > \"$td/result\" || echo \"FAIL: final content mismatch\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_backup_twice \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_backup_twice_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_backup_twice", case_script);
}
