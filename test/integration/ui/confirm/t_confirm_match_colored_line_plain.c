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
    "t_confirm_match_colored_line_plain() {\n"
    "\t# Style inversion: the preview line BODY is plain (uncolored) and only\n"
    "\t# the matched substring carries the side's color (- red / + green).\n"
    "\t# The FNAME:LINE: prefix stays wrapped in the side's color like before,\n"
    "\t# closed by COLOR_RESET before the body starts.\n"
    "\ttd=$1; printf 'XhelloX world\\n' > \"$td/f\"\n"
    "\traw=$(\"$PROG\" hello bye -c -i \"$td/f\" < /dev/null 2>/dev/null)\n"
    "\tif printf '%s\\n' \"$raw\" | grep -qP 'X\\x1b\\[31mhello\\x1b\\[0mX world' && \\\n"
    "\t   printf '%s\\n' \"$raw\" | grep -qP 'X\\x1b\\[32mbye\\x1b\\[0mX world' && \\\n"
    "\t   printf '%s\\n' \"$raw\" | grep -qP '\\x1b\\[31m(\\x1b\\[7m)?[^\\x1b]*f\\x1b\\[27m\\x1b\\[0m:\\x1b\\[31m1\\x1b\\[0m:X' && \\\n"
    "\t   printf '%s\\n' \"$raw\" | grep -qP '\\x1b\\[32m(\\x1b\\[7m)?[^\\x1b]*f\\x1b\\[27m\\x1b\\[0m:\\x1b\\[32m1\\x1b\\[0m:X' && \\\n"
    "\t   ! printf '%s\\n' \"$raw\" | grep -qP '\\x1b\\[0mhello'; then\n"
    "\t\techo PASS > \"$td/result\"\n"
    "\telse\n"
    "\t\techo \"FAIL: expected colored prefix + plain body with colored match, got [$raw]\" > \"$td/result\"\n"
    "\tfi\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_confirm_match_colored_line_plain \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_confirm_match_colored_line_plain_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_confirm_match_colored_line_plain", case_script);
}
