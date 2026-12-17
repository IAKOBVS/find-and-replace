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
    "# Regression: Alt-J in the confirm TUI stopped scrolling when G.total_lines\n"
    "# was capped at vis_end (print_diff_lines returned early).  With 20 lines\n"
    "# and -g, there are 20 diff blocks (40 diff lines); vis_end=13 on a 24-row\n"
    "# terminal.  Alt-J 15 times must still work (total_lines=40), and Enter\n"
    "# must apply the replacement to all lines.\n"
    "t_confirm_interactive_scroll_past_visend() {\n"
    "\ttd=$1\n"
    "\ti=1; while [ \"$i\" -le 20 ]; do printf 'aaa\\n'; i=$((i+1)); done > \"$td/f\"\n"
    "\tphases=\"\"\n"
    "\ti=1; while [ \"$i\" -le 15 ]; do phases=\"$phases --phase 1b6a@50\"; i=$((i+1)); done\n"
    "\tpdrive --winsize 24x80 $phases --phase 0d --tail 'y\\n' -- a X -g -c -i \"$td/f\"\n"
    "\texpected=$(i=1; while [ \"$i\" -le 20 ]; do printf 'XXX\\n'; i=$((i+1)); done)\n"
    "\tif [ \"$(cat \"$td/f\")\" = \"$expected\" ]; then\n"
    "\t\techo PASS > \"$td/result\"\n"
    "\telse\n"
    "\t\techo \"FAIL: f=[$(cat \"$td/f\")]\" > \"$td/result\"\n"
    "\tfi\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_confirm_interactive_scroll_past_visend \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_confirm_interactive_scroll_past_visend_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_confirm_interactive_scroll_past_visend", case_script);
}
