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
    "t_confirm_interactive_garbage_preview_cleared() {\n"
    "\ttd=$1\n"
    "\tprintf 'line 1 match\\nline 2 match\\nline 3 match\\nline 4 match\\n' > \"$td/f\"\n"
    "\tesc=$(printf '\\033')\n"
    "\t# Initial Find is \"match\" (4 lines matched).\n"
    "\t# Ctrl-U clears Find, then type \"line 1\" (1 line matched).\n"
    "\tpdrive --winsize 24x80 --tail '\\x15line 1' --tail '\\x03' -- match replacement -c -i \"$td/f\"\n"
    "\t# In the final redraw frame (after Find: line 1), verify clear-down (\\x1b[J)\n"
    "\t# appears right after the preview lines and before the control header positioning (\\x1b[16;1H).\n"
    "\tlast_frame=$(awk 'BEGIN{RS=\"\\x1b\\\\[H\"} {last=$0} END{print last}' \"$td/out\")\n"
    "\t# Prefix elements carry per-part colors now, so compare the frame with\n"
    "\t# ANSI stripped; the clear-down -> control-header ORDER is checked raw.\n"
    "\tif printf '%s' \"$last_frame\" | grep -q 'Find:    line 1' && \\\n"
    "\t   printf '%s' \"$last_frame\" | sed -E 's/\\x1b\\[[0-9;?]*[a-zA-Z]//g' | grep -q 'f:1:' && \\\n"
    "\t   printf '%s' \"$last_frame\" | grep -q -z \"${esc}\\\\[J.*${esc}\\\\[16;1H\"; then\n"
    "\t\techo PASS > \"$td/result\"\n"
    "\telse\n"
    "\t\techo \"FAIL: clear-down sequence missing between preview and controls in frame: [$last_frame]\" > \"$td/result\"\n"
    "\tfi\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_confirm_interactive_garbage_preview_cleared \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_confirm_interactive_garbage_preview_cleared_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_confirm_interactive_garbage_preview_cleared", case_script);
}
