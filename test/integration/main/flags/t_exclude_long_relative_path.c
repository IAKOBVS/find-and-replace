/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_exclude_long_relative_path() {\n"
    "\ttd=$1\n"
    "\tprintf 'zzz\\n' > \"$td/f\"\n"
    "\tmkdir -p \"$td/a\"\n"
    "\tlen_td=${#td}\n"
    "\tR=$(( (4092 - len_td) / 5 ))\n"
    "\tP=\"$td/\"\n"
    "\ti=0\n"
    "\twhile [ $i -lt \"$R\" ]; do\n"
    "\t\tP=\"${P}a/../\"\n"
    "\t\ti=$((i + 1))\n"
    "\tdone\n"
    "\tP=\"${P}f\"\n"
    "\trc=0\n"
    "\t\"$PROG\" zzz ZZZ -i \"$P\" >/dev/null 2>\"$td/err\" || rc=$?\n"
    "\tif [ \"$rc\" -ne 0 ] && [ \"$(cat \"$td/f\")\" = 'zzz' ] && grep -q 'too large to create a backup file' \"$td/err\"; then\n"
    "\t\techo PASS > \"$td/result\"\n"
    "\telse\n"
    "\t\techo \"FAIL: rc=$rc len_P=${#P} err=[$(cat \"$td/err\")] file=[$(cat \"$td/f\")]\" > \"$td/result\"\n"
    "\tfi\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_exclude_long_relative_path \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_exclude_long_relative_path_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_exclude_long_relative_path", case_script);
}
