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
    "t_grep_interactive_second_root() {\n"
    "\ttd=$1\n"
    "\tgood=1\n"
    "\tmkdir -p \"$td/r1\" \"$td/r2\"\n"
    "\tprintf 'hello one\\n' > \"$td/r1/f1\"\n"
    "\ti=0\n"
    "\twhile [ \"$i\" -lt 40 ]; do\n"
    "\t\ti=$((i + 1))\n"
    "\t\tawk 'BEGIN { for (j = 1; j <= 2000; j++) print \"hello line \" j }' > \"$td/r2/f$i\"\n"
    "\tdone\n"
    "\t# Selecting a match ends the first root TUI. The second root command is\n"
    "\t# adopted by the still-live TUI while it waits for the next key.\n"
    "\tpdrive --phase 0d@800 --tail '' -- hello x --grep -r --include f \"$td/r1\" \"$td/r2\"\n"
    "\tout=$(strip_ansi < \"$td/out\")\n"
    "\t[ \"$(cat \"$td/rc\")\" = 0 ] || good=0\n"
    "\tprintf '%s\\n' \"$out\" | grep -qF 'r1/f1:1:hello one' || good=0\n"
    "\tif [ \"$good\" -eq 1 ]; then\n"
    "\t\techo PASS > \"$td/result\"\n"
    "\telse\n"
    "\t\techo \"FAIL: rc=[$(cat \"$td/rc\" 2>/dev/null)] out=[$out]\" > \"$td/result\"\n"
    "\tfi\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_grep_interactive_second_root \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_grep_interactive_second_root_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_grep_interactive_second_root", case_script);
}
