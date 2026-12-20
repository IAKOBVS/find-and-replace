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
    "t_grep_interactive_key_sweep() {\n"
    "\ttd=$1\n"
    "\tprintf 'hello world\\nsecond line\\n' > \"$td/f\"\n"
    "\tpdrive --noready \\\n"
    "\t\t--phase 1b --phase 68 --phase 6c --phase 77 --phase 62 --phase 30 --phase 24 \\\n"
    "\t\t--phase 78 --phase 58 --phase 64 --phase 64 --phase 63 --phase 77 --phase 1b@200 \\\n"
    "\t\t--phase 69 --phase 61 --phase 7f --phase 08 \\\n"
    "\t\t--phase 1b5b44 --phase 1b5b43 --phase 1b5b41 --phase 1b5b42 \\\n"
    "\t\t--phase 09 --phase 1b5b5a --phase 1b5b337e --phase 15 \\\n"
    "\t\t--phase 1b6a --phase 1b6b --phase 1b78 --phase 1b@200 \\\n"
    "\t\t--phase 0a --phase 0b --phase 0d@200 \\\n"
    "\t\t--tail '' -- hello x --grep \"$td/f\"\n"
    "\trc=$(cat \"$td/rc\" 2>/dev/null)\n"
    "\tcase \"$rc\" in\n"
    "\t\t0|1) echo PASS > \"$td/result\" ;;\n"
    "\t\t*) echo \"FAIL: rc=$rc\" > \"$td/result\" ;;\n"
    "\tesac\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_grep_interactive_key_sweep \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_grep_interactive_key_sweep_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_grep_interactive_key_sweep", case_script);
}
