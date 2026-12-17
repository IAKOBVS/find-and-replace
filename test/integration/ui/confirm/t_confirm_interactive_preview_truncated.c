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
    "t_confirm_interactive_preview_truncated() {\n"
    "\ttd=$1\n"
    "\ti=0\n"
    "\twhile [ \"$i\" -lt 100 ]; do\n"
    "\t\tprintf 'hello %s\\n' \"$i\" >> \"$td/f\"\n"
    "\t\ti=$((i + 1))\n"
    "\tdone\n"
    "\t# >52 matches in one file exceeds the match budget (max_preview_lines*4 =\n"
    "\t# 13*4 at 24 rows), so the per-keystroke scan must stop early: stats gain\n"
    "\t# the \"+\" suffix and the final reprint shows the omitted marker. Exercise\n"
    "\t# both the fixed-string and regex scan paths.\n"
    "\tpdrive --winsize 24x80 --tail '\\r' --tail 'n\\n' -- hello X -c -i -g \"$td/f\"\n"
    "\tfixed_plus=$(grep -c '+ matches' \"$td/out\")\n"
    "\tpdrive --winsize 24x80 --tail '\\r' --tail 'n\\n' -- 'hel.o' X -c -i -gR \"$td/f\"\n"
    "\tregex_plus=$(grep -c '+ matches' \"$td/out\")\n"
    "\tif [ \"$fixed_plus\" -gt 0 ] && [ \"$regex_plus\" -gt 0 ] && grep -q 'some previews omitted' \"$td/out\"; then\n"
    "\t\techo PASS > \"$td/result\"\n"
    "\telse\n"
    "\t\techo \"FAIL: truncation marker missing. fixed_plus=$fixed_plus regex_plus=$regex_plus out=[$(cat \"$td/out\")]\" > \"$td/result\"\n"
    "\tfi\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_confirm_interactive_preview_truncated \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_confirm_interactive_preview_truncated_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_confirm_interactive_preview_truncated", case_script);
}
