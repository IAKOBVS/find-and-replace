/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_flag_order_Z_z() {\n"
    "\ttd=$1; nl=$(printf '\\n_'); nl=\"${nl%_}\"; inp=\"a${nl}b\"\n"
    "\tout=$(printf '%s' \"$inp\" | \"$PROG\" '^b' 'B' -R -Z -z 2>/dev/null)\n"
    "\texp=\"a${nl}b\"\n"
    "\t[ \"$out\" = \"$exp\" ] && echo PASS > \"$td/result\" || echo \"FAIL: expected [a<NL>b] got [$(printf '%s' \"$out\" | tr '\\n' '.')]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_flag_order_Z_z \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_flag_order_Z_z_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_flag_order_Z_z", case_script);
}
