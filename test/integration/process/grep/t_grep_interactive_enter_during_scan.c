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
    "t_grep_interactive_enter_during_scan() {\n"
    "\ttd=$1\n"
    "\tmkdir -p \"$td/dir\"\n"
    "\t# Large enough that the live scan is still running when Enter arrives.\n"
    "\ti=1\n"
    "\twhile [ \"$i\" -le 8 ]; do\n"
    "\t\tawk 'BEGIN { for (j = 1; j <= 100000; j++) print \"hit line \" j }' > \"$td/dir/f$i\"\n"
    "\t\ti=$((i + 1))\n"
    "\tdone\n"
    "\t# Enter must select the highlighted match and emit it to stdout immediately.\n"
    "\t# Ctrl-D 50 ms later makes the old deferred-Enter path fail: it quit before\n"
    "\t# the scan END could flush the pending Enter.\n"
    "\tpdrive --ready '-- [INSERT] --' --phase 0d@0 --phase 04@50 --tail '' -- hit x --grep -r \"$td/dir\"\n"
    "\trc=$(cat \"$td/rc\" 2>/dev/null)\n"
    "\tout=$(sed -n '/\\x1b\\[?1049l/,$p' \"$td/out\" | strip_ansi)\n"
    "\tif [ \"$rc\" = \"0\" ] && printf '%s\\n' \"$out\" | grep -qE ':[0-9]+:hit line'; then\n"
    "\t\techo PASS > \"$td/result\"\n"
    "\telse\n"
    "\t\techo \"FAIL: rc=$rc out=[$out]\" > \"$td/result\"\n"
    "\tfi\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_grep_interactive_enter_during_scan \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_grep_interactive_enter_during_scan_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_grep_interactive_enter_during_scan", case_script);
}
