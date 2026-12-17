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
    "t_grep_interactive_deep_scroll_overdraw() {\n"
    "\ttd=$1\n"
    "\ti=0\n"
    "\twhile [ \"$i\" -lt 40 ]; do\n"
    "\t\ti=$((i + 1))\n"
    "\t\tprintf 'm%02d\\n' \"$i\"\n"
    "\tdone > \"$td/f\"\n"
    "\tkeys=\n"
    "\ti=0\n"
    "\twhile [ \"$i\" -lt 30 ]; do\n"
    "\t\tkeys=\"${keys}1b4a\"\n"
    "\t\ti=$((i + 1))\n"
    "\tdone\n"
    "\tpdrive --phase \"${keys}@50\" --phase '0d@100' --tail '' -- m x --grep \"$td/f\"\n"
    "\tout=$(strip_ansi < \"$td/out\")\n"
    "\tif printf '%s\\n' \"$out\" | grep -qF '15:m15' &&\n"
    "\t   ! printf '%s\\n' \"$out\" | grep -qF '39:m39'; then\n"
    "\t\techo PASS > \"$td/result\"\n"
    "\telse\n"
    "\t\techo \"FAIL: out=[$out]\" > \"$td/result\"\n"
    "\tfi\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_grep_interactive_deep_scroll_overdraw \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_grep_interactive_deep_scroll_overdraw_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_grep_interactive_deep_scroll_overdraw", case_script);
}
