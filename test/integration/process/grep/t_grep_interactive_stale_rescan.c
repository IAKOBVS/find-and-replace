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
    "# Editing FIND while a large scan is still streaming bumps the generation;\n"
    "# match messages queued under the old generation must be discarded.\n"
    "t_grep_interactive_stale_rescan() {\n"
    "\ttd=$1\n"
    "\tmkdir -p \"$td/dir\"\n"
    "\ti=1\n"
    "\twhile [ \"$i\" -le 4 ]; do\n"
    "\t\tawk 'BEGIN { for (j = 1; j <= 60000; j++) print \"hit line \" j }' > \"$td/dir/f$i\"\n"
    "\t\ti=$((i + 1))\n"
    "\tdone\n"
    "\tpdrive --phase 68@0 --phase 0d@2000 --tail '' -- hit x --grep -r \"$td/dir\"\n"
    "\trc=$(cat \"$td/rc\" 2>/dev/null)\n"
    "\tcase \"$rc\" in\n"
    "\t\t0|1) echo PASS > \"$td/result\" ;;\n"
    "\t\t*) echo \"FAIL: rc=$rc\" > \"$td/result\" ;;\n"
    "\tesac\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_grep_interactive_stale_rescan \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_grep_interactive_stale_rescan_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_grep_interactive_stale_rescan", case_script);
}
