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
    "# Regression: grep TUI always showed \"[INSERT]\" and never switched to\n"
    "# \"[NORMAL]\" on Esc.  Verify Esc toggles the label, then Enter exits.\n"
    "t_grep_interactive_vim_mode() {\n"
    "\ttd=$1\n"
    "\tprintf 'hello world\\n' > \"$td/f\"\n"
    "\t# --noready sends all phases immediately; Esc enters NORMAL mode,\n"
    "\t# Enter exits.  Use @2000d (200ms delay before Enter) so the ESC\n"
    "\t# parser's 100ms VTIME window expires before the Enter byte arrives;\n"
    "\t# otherwise the ESC handler consumes Enter as part of the sequence.\n"
    "pdrive --noready --phase 1b --phase 0d@200 --tail '' -- hello x --grep \"$td/f\"\n"
    "\tout=$(strip_ansi < \"$td/out\")\n"
    "\tif printf '%s\\n' \"$out\" | grep -qF '[INSERT]' && \\\n"
    "\t   printf '%s\\n' \"$out\" | grep -qF '[NORMAL]'; then\n"
    "\t\techo PASS > \"$td/result\"\n"
    "\telse\n"
    "\t\techo \"FAIL: out=[$out]\" > \"$td/result\"\n"
    "\tfi\n"
    "}\n"
    "\n"
    "case_dir=$1\n"
    "mkdir -p \"$case_dir\"\n"
    "if ! t_grep_interactive_vim_mode \"$case_dir\"; then\n"
    "\t[ -s \"$case_dir/result\" ] || echo \"FAIL: test exited with error\" > \"$case_dir/result\"\n"
    "fi\n"
    "[ -s \"$case_dir/result\" ] || echo \"FAIL: no result written\" > \"$case_dir/result\"\n";

int
t_grep_interactive_vim_mode_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	return far_shell_case("t_grep_interactive_vim_mode", case_script);
}
