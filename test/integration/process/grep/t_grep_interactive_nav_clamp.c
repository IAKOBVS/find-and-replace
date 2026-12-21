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
    "t_grep_interactive_nav_clamp() {\n"
    "\ttd=$1\n"
    "\tgood=1\n"
    "\tmkdir -p \"$td/d\"\n"
    "\tprintf 'a\\nab\\nabb\\n' > \"$td/d/f\"\n"
    "\t# 7-row terminal: the preview collapses to one line. Alt-J selects\n"
    "\t# match 2; typing 'b' narrows to one match and clamps the selection.\n"
    "\t# ESC then j j moves to the shorter Include field and clamps the\n"
    "\t# cursor into that field before Enter emits the match.\n"
    "\tpdrive --winsize 7x40 --phase 1b6a --phase 62@300 --phase 1b@300 --phase 6a@250 --phase 6a@150 --phase 0d@300 --tail '' -- ab x --grep -r --include f \"$td/d\"\n"
    "\tout=$(strip_ansi < \"$td/out\")\n"
    "\t[ \"$(cat \"$td/rc\")\" = 0 ] || good=0\n"
    "\tprintf '%s\\n' \"$out\" | grep -qF ':3:abb' || good=0\n"
    "\tif [ \"$good\" -eq 1 ]; then\n"
    "\t\techo PASS > \"$td/result\"\n"
    "\telse\n"
    "\t\techo \"FAIL: rc=[$(cat \"$td/rc\" 2>/dev/null)] out=[$out]\" > \"$td/result\"\n"
    "\tfi\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_grep_interactive_nav_clamp \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_grep_interactive_nav_clamp_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_grep_interactive_nav_clamp", case_script);
}
