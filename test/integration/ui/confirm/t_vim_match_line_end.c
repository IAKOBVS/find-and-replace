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
    "t_vim_match_line_end() {\n"
    "\ttd=$1; printf 'a\\nb\\nc\\n' > \"$td/f\"\n"
    "\tout=$(printf 'y\\n' | \"$PROG\" 'a\\nb' 'X' -c -i -R \"$td/f\" 2>/dev/null)\n"
    "\tclean_out=$(printf '%s\\n' \"$out\" | sed 's/\\x1b\\[[0-9;]*m//g')\n"
    "\tif [ \"$(cat \"$td/f\")\" = 'X\n"
    "c' ] && printf '%s\\n' \"$clean_out\" | grep -q -- ':1:a' && printf '%s\\n' \"$clean_out\" | grep -q -- ':2:b' && printf '%s\\n' \"$clean_out\" | grep -q -- ':1:X' && ! printf '%s\\n' \"$clean_out\" | grep -q -- ':3:c'; then\n"
    "\t\techo PASS > \"$td/result\"\n"
    "\telse\n"
    "\t\techo \"FAIL: file=[$(cat \"$td/f\")] out=[$clean_out]\" > \"$td/result\"\n"
    "\tfi\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_vim_match_line_end \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_vim_match_line_end_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_vim_match_line_end", case_script);
}
