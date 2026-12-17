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
    "# Runs the tool under a pty, feeding --phase hex bytes (default 100ms sleep\n"
    "# before each; @MS overrides) and --tail literal text, capturing pty output to\n"
    "# $td/out and the child outcome (0 / 1 / sig:<N> / timeout) to $td/rc. Waits\n"
    "# for the TUI's '-- [INSERT] --' render by default (--noready disables).\n"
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
    "t_confirm_preview_many_blocks() {\n"
    "\ttd=$1\n"
    "\ti=1; : > \"$td/f\"\n"
    "\twhile [ $i -le 5000 ]; do\n"
    "\t\tif [ $((i % 100)) -eq 0 ]; then printf 'X\\n' >> \"$td/f\"; else printf 'line\\n' >> \"$td/f\"; fi\n"
    "\t\ti=$((i + 1))\n"
    "\tdone\n"
    "\tout=$(printf 'y\\n' | \"$PROG\" X Y -c -i -g \"$td/f\" 2>/dev/null)\n"
    "\tclean_out=$(printf '%s\\n' \"$out\" | sed 's/\\x1b\\[[0-9;]*m//g')\n"
    "\tn=$(printf '%s\\n' \"$clean_out\" | grep -c -- ':X$')\n"
    "\tyg=$(tr -cd 'Y' < \"$td/f\" | wc -c)\n"
    "\txg=$(tr -cd 'X' < \"$td/f\" | wc -c)\n"
    "\t[ \"$n\" -eq 50 ] && [ \"$yg\" -eq 50 ] && [ \"$xg\" -eq 0 ] && printf '%s\\n' \"$clean_out\" | grep -q -- ':100:X' && printf '%s\\n' \"$clean_out\" | grep -q -- ':5000:X' && printf '%s\\n' \"$clean_out\" | grep -q -- ':5000:Y' && echo PASS > \"$td/result\" || echo \"FAIL: n=$n yg=$yg xg=$xg out=[$(printf '%s\\n' \"$clean_out\" | head -3)]\" > \"$td/result\"\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_confirm_preview_many_blocks \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_confirm_preview_many_blocks_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_confirm_preview_many_blocks", case_script);
}
