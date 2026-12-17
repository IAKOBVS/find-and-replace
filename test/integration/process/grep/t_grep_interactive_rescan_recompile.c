/* SPDX-License-Identifier: MIT */
#include "integration_case.h"

static const char case_script[] =
    "#!/bin/sh\n"
    "PROG_DIR=\"/home/james/.local/src/iakobvs-workspace/find-and-replace\"\n"
    "PROG=${PROG:-\"$PROG_DIR/find-and-replace\"}\n"
    ". \"$PROG_DIR/test/support/lib.sh\"\n"
    "\n"
    "PDRV=\"$PROG_DIR/tests/pty_drive\"\n"
    "\n"
    "# pdrive [--out FILE] [--rc FILE] [--noready] [--phase HEX[@MS] ...] [--tail TEXT] -- [tool args...]\n"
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
    "strip_ansi() {\n"
    "\tsed 's/\\x1b\\[[0-9;]*m//g'\n"
    "}\n"
    "\n"
    "t_grep_interactive_rescan_recompile() {\n"
    "\ttd=$1\n"
    "\tprintf 'there is no point\\nfoo bar\\n' > \"$td/f\"\n"
    "\t# Start with find='t', type 'here is no point' (hex) to make it\n"
    "\t# 'there is no point', then Ctrl-D to exit.  Before the fix the\n"
    "\t# child dies from SIGSEGV.\n"
    "\t# 68657265206973206e6f20706f696e74 = 'here is no point'\n"
    "\t# 04 = Ctrl-D\n"
    "pdrive --phase 68657265206973206e6f20706f696e74 --phase 04 --tail '' -- t x --grep \"$td/f\"\n"
    "\trc=$(cat \"$td/rc\")\n"
    "\tcase \"$rc\" in\n"
    "\t\tsig:*)\n"
    "\t\t\techo \"FAIL: child crashed ($rc)\" > \"$td/result\" ;;\n"
    "\t\t*)\n"
    "\t\t\techo PASS > \"$td/result\" ;;\n"
    "\tesac\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_grep_interactive_rescan_recompile \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_grep_interactive_rescan_recompile_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_grep_interactive_rescan_recompile", case_script);
}
