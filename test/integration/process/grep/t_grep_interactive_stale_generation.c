/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    FAR_CASE_ROOT
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    FAR_CASE_PTY_DRIVER
    "\n"
    "pdrive() {\n"
    "\tuse_ready=1\n"
    "\tfor a in \"$@\"; do\n"
    "\t\tcase \"$a\" in\n"
    "\t\t\t--ready) use_ready=0 ;;\n"
    "\t\t\t--noready) use_ready=0 ;;\n"
    "\t\tesac\n"
    "\tdone\n"
    "\tif [ \"$use_ready\" -eq 1 ]; then\n"
    "\t\tset -- --ready '-- [INSERT] --' \"$@\"\n"
    "\tfi\n"
    "\t\"$PDRV\" --prog \"$PROG\" --out \"$td/out\" --rc \"$td/rc\" \"$@\" >/dev/null 2>&1\n"
    "}\n"
    "\n"
    "t_grep_interactive_stale_generation() {\n"
    "\ttd=$1\n"
    "\tgood=1\n"
    "\tawk 'BEGIN { for (j = 1; j <= 1000000; j++) if (j % 20000 == 0) print \"hit line \" j; else print \"miss line \" j }' > \"$td/f\"\n"
    "\t# A tall terminal keeps hundreds of match messages in flight. Typing\n"
    "\t# while the first scan is still publishing bumps the generation, so\n"
    "\t# leftover messages from the old scan are discarded, not appended.\n"
    "\tpdrive --winsize 50x100 --phase 20@0 --phase 0d@1500 --phase 04@1000 --tail '' -- hit x --grep \"$td/f\"\n"
    "\t[ \"$(cat \"$td/rc\")\" = 0 ] || good=0\n"
    "\tif [ \"$good\" -eq 1 ]; then\n"
    "\t\techo PASS > \"$td/result\"\n"
    "\telse\n"
    "\t\techo \"FAIL: rc=[$(cat \"$td/rc\" 2>/dev/null)]\" > \"$td/result\"\n"
    "\tfi\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_grep_interactive_stale_generation \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_grep_interactive_stale_generation_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_grep_interactive_stale_generation", case_script);
}
