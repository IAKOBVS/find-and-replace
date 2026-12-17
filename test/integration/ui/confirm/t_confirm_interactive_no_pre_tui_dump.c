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
    "t_confirm_interactive_no_pre_tui_dump() {\n"
    "\ttd=$1; printf 'hello world\\n' > \"$td/f\"\n"
    "\tesc=$(printf '\\033')\n"
    "\t# Pass 1 must only cache files for the interactive editor; the whole diff\n"
    "\t# must not be dumped to stdout before the TUI opens (which also stalled\n"
    "\t# startup with -g on a large tree). The alt-screen enter \\x1b[?1049h is\n"
    "\t# the first thing the TUI emits, so any preview line before it is a dump.\n"
    "\tpdrive --tail '\\x03' -- hello replacement -c -i \"$td/f\"\n"
    "\tclean_out=$(sed 's/\\x1b\\[[0-9;]*m//g' \"$td/out\")\n"
    "\tif printf '%s\\n' \"$clean_out\" | awk -v esc=\"$esc\" '\n"
    "\t\t{ buf = buf $0 \"\\n\" }\n"
    "\t\tEND {\n"
    "\t\t\to = index(buf, esc \"[?1049h\")\n"
    "\t\t\tp = index(buf, \"f:1:hello\")\n"
    "\t\t\texit (o > 0 && p > o ? 0 : 1)\n"
    "\t\t}\n"
    "\t'; then\n"
    "\t\techo PASS > \"$td/result\"\n"
    "\telse\n"
    "\t\techo \"FAIL: preview leaked before TUI. out=[$(cat \"$td/out\")]\" > \"$td/result\"\n"
    "\tfi\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_confirm_interactive_no_pre_tui_dump \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_confirm_interactive_no_pre_tui_dump_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_confirm_interactive_no_pre_tui_dump", case_script);
}
