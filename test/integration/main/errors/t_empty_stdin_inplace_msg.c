/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "t_empty_stdin_inplace_msg() {\n"
    "\ttd=$1\n"
    "\tmsg=$(printf '' | \"$PROG\" foo bar -i 2>&1 >/dev/null)\n"
    "\t[ \"$(echo \"$msg\" | grep -c 'backup')\" -ge 1 ] && echo PASS > \"$td/result\" || echo \"FAIL: expected error about backup, got [$msg]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_empty_stdin_inplace_msg \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_empty_stdin_inplace_msg_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_empty_stdin_inplace_msg", case_script);
}
