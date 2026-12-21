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
    "t_confirm_interactive_scroll_and_clamp() {\n"
    "\ttd=$1\n"
    "\tgood=1\n"
    "\tprintf 'a\\nab\\nac\\n' > \"$td/f\"\n"
    "\t# 7-row terminal: one preview line. Alt-J twice scrolls, Alt-K scrolls\n"
    "\t# back up, Alt-J again, then typing 'b' narrows the matches so the\n"
    "\t# selection clamps. Enter applies the narrowed FIND.\n"
    "\tpdrive --winsize 7x40 --phase 1b6a --phase 1b6a --phase 1b6b --phase 1b6a --phase 62@300 --phase 0d@300 --tail 'y\\n' -- a X -g -c -i \"$td/f\"\n"
    "\t[ \"$(cat \"$td/f\")\" = 'a\n"
    "X\n"
    "ac' ] || good=0\n"
    "\t# Enter on an invalid FIND only breaks the key handling; Ctrl-D exits.\n"
    "\t# The pattern becomes invalid inside the TUI: 'a' is valid, then '[' is\n"
    "\t# typed while regex mode is on.\n"
    "\tprintf 'hello world\\n' > \"$td/g\"\n"
    "\tpdrive --phase 5b --phase 0d@300 --phase 04@300 --tail '' -- a HI -c -i -R \"$td/g\"\n"
    "\t[ \"$(cat \"$td/rc\")\" = 1 ] || good=0\n"
    "\t[ \"$(cat \"$td/g\")\" = 'hello world' ] || good=0\n"
    "\tif [ \"$good\" -eq 1 ]; then\n"
    "\t\techo PASS > \"$td/result\"\n"
    "\telse\n"
    "\t\techo \"FAIL: f=[$(cat \"$td/f\")] g=[$(cat \"$td/g\")] rc=[$(cat \"$td/rc\" 2>/dev/null)]\" > \"$td/result\"\n"
    "\tfi\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_confirm_interactive_scroll_and_clamp \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_confirm_interactive_scroll_and_clamp_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_confirm_interactive_scroll_and_clamp", case_script);
}
