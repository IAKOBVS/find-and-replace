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
    "t_vim_normal_mode_word_motions() {\n"
    "\ttd=$1; printf 'foo bar az\\n' > \"$td/f\"\n"
    "\t# ESC then vim motions: 0 w w x b w w\n"
    "\tpdrive --phase 1b --phase 30@150 --phase 77 --phase 77 --phase 78 --phase 62 --phase 77 --phase 77 --phase 0d --tail 'y\\n' -- 'foo bar baz' X -c -i \"$td/f\"\n"
    "\tif [ \"$(cat \"$td/rc\")\" = 0 ] && [ \"$(cat \"$td/f\")\" = 'X' ] && grep -q 'Find:    foo bar az' \"$td/out\"; then\n"
    "\t\techo PASS > \"$td/result\"\n"
    "\telse\n"
    "\t\techo \"FAIL: rc=[$(cat \"$td/rc\")] f=[$(cat \"$td/f\")] out=[$(sed 's/\\x1b\\[[0-9;]*m//g' \"$td/out\" 2>/dev/null | tr '\\n' ' ' | cut -c1-200)]\" > \"$td/result\"\n"
    "\tfi\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_vim_normal_mode_word_motions \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_vim_normal_mode_word_motions_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_vim_normal_mode_word_motions", case_script);
}
