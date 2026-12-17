/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_G_inplace_backup() {\n"
    "\ttd=$1; printf 'la la la\\n' > \"$td/f\"\n"
    "\t\"$PROG\" la lu -i.bak -G \"$td/f\" 2>/dev/null\n"
    "\tc=$(cat \"$td/f\"); b=$(cat \"$td/f.bak\" 2>/dev/null)\n"
    "\t[ \"$c\" = 'lu la la' ] && [ \"$b\" = 'la la la' ] && echo PASS > \"$td/result\" || echo \"FAIL: content [$c] backup [$b]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_G_inplace_backup \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_G_inplace_backup_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_G_inplace_backup", case_script);
}
